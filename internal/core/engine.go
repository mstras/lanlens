// Package core is the LANLens engine shared by the hub and agents: it merges sweeps into
// multi-site state, derives events, tracks people's location, runs AI identification and
// alerts, and serves the HTTP API used by the web UI.
package core

import (
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mstras/lanlens/internal/ai"
	"github.com/mstras/lanlens/internal/model"
	"github.com/mstras/lanlens/internal/notify"
	"github.com/mstras/lanlens/internal/scan"
	"github.com/mstras/lanlens/internal/store"
)

var mobile = map[string]bool{"phone": true, "watch": true, "tablet": true, "laptop": true}

// presenceRank: things people carry beat things they might leave behind.
var presenceRank = map[string]int{"watch": 4, "phone": 3, "tablet": 2, "laptop": 1}

type Config struct {
	Role            string // "hub" or "agent"
	Version         string
	OfflineAfter    int
	PersonAwayAfter float64
	RetentionDays   int

	AI             ai.Config
	AIAuto         bool
	AIAutoPortscan bool
	AIAutoDelay    float64
	AIPerCycle     int
	AIMinConf      float64

	Alerts        []string
	AlertNew      bool
	AlertWatched  bool
	AlertIPChange bool
	AlertPerson   bool

	SecurityEvery time.Duration // automatic security checks per site (0 = off)
	Webhooks      []string      // POST every event as JSON
}

// Executor runs a job on the machine attached to a site (locally or via the agent link).
type Executor func(site string, job model.Job) (json.RawMessage, error)

type JobState struct {
	State    string  `json:"state"`
	Error    string  `json:"error,omitempty"`
	Started  float64 `json:"started,omitempty"`
	Finished float64 `json:"finished,omitempty"`
	Deep     bool    `json:"deep,omitempty"`
}

type Engine struct {
	Cfg  Config
	S    *store.Store
	Exec Executor

	// Hooks for role-specific behaviour.
	CreateSite  func(name string) (*model.Site, string, error) // hub: enrollment
	DeleteSite  func(id string)                                // hub: drop agent link
	ExtraStatus func() map[string]any                          // agent: hub link status

	jobs    sync.Map // key -> *JobState
	aiJobs  sync.Map
	secJobs sync.Map // site -> running security check
	aiMu    sync.Mutex
}

func New(cfg Config, s *store.Store) *Engine {
	if cfg.OfflineAfter == 0 {
		cfg.OfflineAfter = 3
	}
	if cfg.PersonAwayAfter == 0 {
		cfg.PersonAwayAfter = 900
	}
	if cfg.AIMinConf == 0 {
		cfg.AIMinConf = 0.5
	}
	if cfg.AIPerCycle == 0 {
		cfg.AIPerCycle = 3
	}
	if cfg.RetentionDays == 0 {
		cfg.RetentionDays = 90
	}
	return &Engine{Cfg: cfg, S: s}
}

func (e *Engine) alert(title, body string) {
	if len(e.Cfg.Alerts) > 0 {
		notify.Send(e.Cfg.Alerts, title, body)
	}
}

// EnsureSite creates a site record if missing (caller must not hold the lock).
func (e *Engine) EnsureSite(id, name string, local bool) *model.Site {
	e.S.Lock()
	defer e.S.Unlock()
	st := e.S.Sites[id]
	if st == nil {
		st = &model.Site{ID: id, Name: name, Created: model.Now()}
		e.S.Sites[id] = st
	}
	st.Local = local
	if name != "" && st.Name == "" {
		st.Name = name
	}
	e.S.Touch()
	return st
}

// SiteFresh reports whether a site's data is current (local, or agent heard from recently).
func (e *Engine) siteFresh(st *model.Site) bool {
	if st == nil {
		return false
	}
	if st.Local || st.Connected {
		return true
	}
	iv := float64(st.Interval)
	if iv == 0 {
		iv = 120
	}
	return model.Now()-st.LastSeen < 3*iv
}

func tracks(d *model.Device) bool {
	if d.Presence != nil {
		return *d.Presence
	}
	return mobile[d.EffectiveType()]
}

// ApplySweep merges one discovery pass for a site into state and emits events/alerts.
func (e *Engine) ApplySweep(siteID string, sw model.Sweep) {
	type alertMsg struct{ title, body string }
	var alerts []alertMsg
	var newOnes []string

	e.S.Lock()
	st := e.S.Sites[siteID]
	if st == nil {
		e.S.Unlock()
		return
	}
	ts := sw.TS
	if ts == 0 {
		ts = model.Now()
	}
	firstRun := true
	for _, d := range e.S.Devices {
		if d.Site == siteID {
			firstRun = false
			break
		}
	}
	seen := map[string]bool{}
	for _, h := range sw.Hosts {
		mac := scan.NormMAC(h.MAC)
		if mac == "" || h.IP == "" {
			continue
		}
		seen[mac] = true
		k := store.Key(siteID, mac)
		d := e.S.Devices[k]
		isGW := sw.Gateway != "" && h.IP == sw.Gateway
		if d == nil {
			d = &model.Device{Site: siteID, MAC: mac, IP: h.IP, Hostname: h.Hostname, Vendor: scan.Vendor(mac),
				Randomized: scan.Randomized(mac), IsSelf: h.Self, IsGateway: isGW, Online: true,
				FirstSeen: ts, LastSeen: ts, Known: h.Self || isGW, Ports: []model.Port{}}
			e.mergeEvidence(d, h.Evidence)
			e.inheritAcrossSites(d)
			d.AutoType = guess(d)
			e.S.Devices[k] = d
			e.S.AddEvent(model.Event{TS: ts, Site: siteID, MAC: mac, Kind: "new", Detail: strings.TrimSpace(h.IP + " " + d.Vendor)})
			if !firstRun && !d.Known {
				newOnes = append(newOnes, fmt.Sprintf("• %s — %s (%s)", d.Label(), h.IP, mac))
			}
			continue
		}
		if !d.Online {
			e.S.AddEvent(model.Event{TS: ts, Site: siteID, MAC: mac, Kind: "online", Detail: h.IP})
			if d.Watched {
				alerts = append(alerts, alertMsg{d.Label() + " came online", fmt.Sprintf("%s (%s) at %s", d.Label(), h.IP, st.Name)})
			}
		}
		if d.IP != h.IP {
			e.S.AddEvent(model.Event{TS: ts, Site: siteID, MAC: mac, Kind: "ip_change", Detail: d.IP + " → " + h.IP})
			if e.Cfg.AlertIPChange {
				alerts = append(alerts, alertMsg{d.Label() + " changed IP", d.IP + " → " + h.IP})
			}
		}
		d.IP, d.Online, d.Missed, d.LastSeen, d.IsGateway, d.IsSelf = h.IP, true, 0, ts, isGW, h.Self
		if h.Hostname != "" {
			d.Hostname = h.Hostname
		}
		e.mergeEvidence(d, h.Evidence)
		d.AutoType = guess(d)
	}
	if len(seen) > 1 { // an empty/failed sweep (only ourselves) must not mark everything offline
		for _, d := range e.S.Devices {
			if d.Site != siteID || !d.Online || seen[d.MAC] {
				continue
			}
			d.Missed++
			if d.Missed >= e.Cfg.OfflineAfter {
				d.Online = false
				e.S.AddEvent(model.Event{TS: ts, Site: siteID, MAC: d.MAC, Kind: "offline", Detail: d.IP})
				if d.Watched {
					alerts = append(alerts, alertMsg{d.Label() + " went offline", fmt.Sprintf("%s (%s) at %s", d.Label(), d.IP, st.Name)})
				}
			}
		}
	}
	netAlerts := e.applyNet(st, sw)
	st.LastSeen = model.Now()
	st.Networks, st.Gateway, st.Limited = sw.Networks, sw.Gateway, sw.Limited
	st.LastScan = &model.ScanInfo{TS: ts, Duration: sw.Duration, Found: len(seen), Error: strings.Join(sw.Errors, "; ")}
	siteName := st.Name
	e.S.Touch()
	e.S.Unlock()

	for _, a := range netAlerts {
		e.alert(a[0], a[1])
	}
	if len(newOnes) > 0 && e.Cfg.AlertNew {
		e.alert(fmt.Sprintf("🆕 %d new device(s) at %s", len(newOnes), siteName), strings.Join(newOnes, "\n"))
	}
	if e.Cfg.AlertWatched {
		for _, a := range alerts {
			e.alert(a.title, a.body)
		}
	}
	e.UpdatePresence()
}

func (e *Engine) mergeEvidence(d *model.Device, ev map[string]any) {
	if len(ev) == 0 {
		return
	}
	if d.Evidence == nil {
		d.Evidence = map[string]any{}
	}
	for k, v := range ev {
		d.Evidence[k] = v
	}
	if d.Hostname == "" {
		if m, ok := ev["mdns"].(map[string]any); ok {
			if h, ok := m["host"].(string); ok {
				d.Hostname = h
			}
		}
	}
}

// inheritAcrossSites copies user settings from the same (non-random) MAC seen at another site,
// so a laptop named at home is already named when it shows up at the office.
func (e *Engine) inheritAcrossSites(d *model.Device) {
	if d.Randomized {
		return
	}
	for _, o := range e.S.Devices {
		if o.MAC == d.MAC && o.Site != d.Site {
			d.Name, d.Type, d.Notes, d.OwnerID, d.Presence, d.Known = o.Name, o.Type, o.Notes, o.OwnerID, o.Presence, o.Known
			d.Make, d.Model, d.AIOS, d.Software, d.AIType, d.AIName, d.AIConfidence, d.AIReason, d.AIChecked =
				o.Make, o.Model, o.AIOS, o.Software, o.AIType, o.AIName, o.AIConfidence, o.AIReason, o.AIChecked
			return
		}
	}
}

func guess(d *model.Device) string {
	var ports []int
	for _, p := range d.Ports {
		ports = append(ports, p.Port)
	}
	t := scan.Guess(d.Hostname, d.Vendor, d.Randomized, d.IsGateway, ports)
	if d.IsSelf && t == "unknown" {
		t = "computer"
	}
	return t
}

// UpdatePresence recomputes where each person is, based on their presence devices across all sites.
func (e *Engine) UpdatePresence() {
	type alertMsg struct{ title, body string }
	var alerts []alertMsg
	now := model.Now()
	e.S.Lock()
	for _, p := range e.S.People {
		var tracked []*model.Device
		for _, d := range e.S.Devices {
			if d.OwnerID == p.ID && tracks(d) {
				tracked = append(tracked, d)
			}
		}
		if len(tracked) == 0 {
			continue
		}
		var best *model.Device
		var last float64
		for _, d := range tracked {
			if d.LastSeen > last {
				last = d.LastSeen
			}
			if !d.Online || !e.siteFresh(e.S.Sites[d.Site]) {
				continue
			}
			if best == nil {
				best = d
				continue
			}
			rd, rb := presenceRank[d.EffectiveType()], presenceRank[best.EffectiveType()]
			if rd > rb || (rd == rb && d.LastSeen > best.LastSeen) {
				best = d
			}
		}
		// stay put while any presence device is still online where they are (prevents flapping
		// when, say, a phone is at home and a laptop is online at the office)
		stillHere := false
		for _, d := range tracked {
			if d.Site == p.SiteID && d.Online && e.siteFresh(e.S.Sites[d.Site]) {
				stillHere = true
			}
		}
		loc := p.SiteID
		switch {
		case stillHere && p.Changed != 0:
		case best != nil:
			loc = best.Site
		case now-last > e.Cfg.PersonAwayAfter:
			loc = ""
		}
		if loc == p.SiteID && p.Changed != 0 {
			continue
		}
		first := p.Changed == 0
		prev := p.SiteID
		p.SiteID, p.Changed = loc, now
		e.S.Touch()
		if first {
			continue
		}
		if loc != "" {
			name := e.S.Sites[loc].Name
			via := ""
			if best != nil {
				via = " · via " + best.Label()
			}
			e.S.AddEvent(model.Event{TS: now, Site: loc, MAC: macOf(best), Kind: "arrived", Detail: "at " + name + via, PersonID: p.ID})
			if p.Notify && e.Cfg.AlertPerson {
				alerts = append(alerts, alertMsg{fmt.Sprintf("%s %s arrived at %s", or(p.Emoji, "👤"), p.Name, name), p.Name + " is at " + name + via})
			}
		} else {
			name := ""
			if s := e.S.Sites[prev]; s != nil {
				name = s.Name
			}
			e.S.AddEvent(model.Event{TS: now, Site: prev, Kind: "left", Detail: "left " + name, PersonID: p.ID})
			if p.Notify && e.Cfg.AlertPerson {
				alerts = append(alerts, alertMsg{fmt.Sprintf("%s %s left %s", or(p.Emoji, "👤"), p.Name, name), p.Name + " has left " + name})
			}
		}
	}
	e.S.Unlock()
	for _, a := range alerts {
		e.alert(a.title, a.body)
	}
}

func macOf(d *model.Device) string {
	if d == nil {
		return ""
	}
	return d.MAC
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ---------- jobs ----------

func (e *Engine) device(site, mac string) (model.Device, bool) {
	e.S.RLock()
	defer e.S.RUnlock()
	d := e.S.Devices[store.Key(site, mac)]
	if d == nil {
		return model.Device{}, false
	}
	return *d, true
}

// StartPortScan runs a port scan on the site's machine in the background.
func (e *Engine) StartPortScan(site, mac string, deep bool, top int) error {
	k := store.Key(site, mac)
	if v, ok := e.jobs.Load(k); ok && v.(*JobState).State == "running" {
		return nil
	}
	if _, ok := e.device(site, mac); !ok {
		return fmt.Errorf("device not found")
	}
	e.jobs.Store(k, &JobState{State: "running", Started: model.Now(), Deep: deep})
	go func() { _ = e.portScan(site, mac, deep, top) }()
	return nil
}

func (e *Engine) portScan(site, mac string, deep bool, top int) error {
	k := store.Key(site, mac)
	d, _ := e.device(site, mac)
	fail := func(err error) error {
		e.jobs.Store(k, &JobState{State: "error", Error: err.Error(), Finished: model.Now()})
		return err
	}
	if e.Exec == nil {
		return fail(fmt.Errorf("no executor"))
	}
	raw, err := e.Exec(site, model.Job{Kind: "portscan", MAC: mac, IP: d.IP, Deep: deep, Top: top})
	if err != nil {
		return fail(err)
	}
	var res model.PortScanResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return fail(err)
	}
	e.ApplyPortScan(site, mac, res, deep)
	e.jobs.Store(k, &JobState{State: "done", Finished: model.Now()})
	return nil
}

func (e *Engine) ApplyPortScan(site, mac string, res model.PortScanResult, deep bool) {
	e.S.Lock()
	defer e.S.Unlock()
	d := e.S.Devices[store.Key(site, mac)]
	if d == nil {
		return
	}
	if res.Ports == nil {
		res.Ports = []model.Port{}
	}
	d.Ports, d.PortsScanned = res.Ports, model.Now()
	if res.OSGuess != "" {
		d.OSGuess = res.OSGuess
	}
	if d.Evidence == nil {
		d.Evidence = map[string]any{}
	}
	var pl []string
	for _, p := range res.Ports {
		pl = append(pl, strings.TrimSpace(fmt.Sprintf("%d/%s %s %s", p.Port, p.Proto, p.Service, p.Product)))
	}
	d.Evidence["ports"] = pl
	if len(res.HTTP) > 0 {
		d.Evidence["http"] = res.HTTP
	}
	d.AutoType = guess(d)
	detail := fmt.Sprintf("%d open port(s)", len(res.Ports))
	if deep {
		detail += " · deep"
	}
	e.S.AddEvent(model.Event{Site: site, MAC: mac, Kind: "portscan", Detail: detail})
}

func (e *Engine) jobState(m *sync.Map, k string) *JobState {
	if v, ok := m.Load(k); ok {
		return v.(*JobState)
	}
	return nil
}

// ---------- AI ----------

func (e *Engine) evidenceFor(d model.Device) map[string]any {
	ev := map[string]any{
		"mac_oui": d.MAC[:8], "mac_vendor": d.Vendor, "mac_randomized": d.Randomized,
		"is_network_gateway": d.IsGateway, "hostname": d.Hostname, "os_guess": d.OSGuess,
	}
	for k, v := range d.Evidence {
		switch k {
		case "mdns":
			ev["mdns_bonjour"] = v
		case "ssdp":
			ev["upnp_ssdp"] = v
		case "ports":
			ev["open_ports"] = v
		default:
			ev[k] = v
		}
	}
	for k, v := range ev {
		if v == nil || v == "" {
			delete(ev, k)
		}
	}
	return ev
}

func (e *Engine) StartIdentify(site, mac string) error {
	if !e.Cfg.AI.Enabled() {
		return fmt.Errorf("AI is not configured (set AI_PROVIDER and AI_API_KEY)")
	}
	k := store.Key(site, mac)
	if js := e.jobState(&e.aiJobs, k); js != nil && (js.State == "running" || js.State == "queued") {
		return nil
	}
	e.aiJobs.Store(k, &JobState{State: "queued", Started: model.Now()})
	go e.Identify(site, mac, e.Cfg.AIAutoPortscan)
	return nil
}

func (e *Engine) Identify(site, mac string, portscanFirst bool) {
	e.aiMu.Lock() // one at a time keeps us inside provider rate limits
	defer e.aiMu.Unlock()
	k := store.Key(site, mac)
	e.aiJobs.Store(k, &JobState{State: "running", Started: model.Now()})
	d, ok := e.device(site, mac)
	if !ok {
		return
	}
	if portscanFirst && d.PortsScanned == 0 && d.Online {
		e.jobs.Store(k, &JobState{State: "running", Started: model.Now()})
		if e.portScan(site, mac, false, 0) == nil {
			d, _ = e.device(site, mac)
		}
	}
	res, err := e.Cfg.AI.Identify(e.evidenceFor(d), scan.Types)
	e.S.Lock()
	defer e.S.Unlock()
	dp := e.S.Devices[k]
	if dp == nil {
		return
	}
	dp.AIChecked = model.Now()
	if err != nil {
		dp.AIError = err.Error()
		if len(dp.AIError) > 300 {
			dp.AIError = dp.AIError[:300]
		}
		e.aiJobs.Store(k, &JobState{State: "error", Error: dp.AIError})
		e.S.Touch()
		return
	}
	conf := res.Confidence
	if conf != nil {
		c := min(1, max(0, *conf))
		conf = &c
	}
	confident := conf != nil && *conf >= e.Cfg.AIMinConf
	t := res.DeviceType
	if !scan.ValidType(t) || !confident || dp.IsSelf || (dp.IsGateway && t != "router" && t != "ap") {
		t = ""
	}
	clean := func(s string) string {
		s = strings.TrimSpace(s)
		if s == "null" {
			return ""
		}
		if len(s) > 160 {
			s = s[:160]
		}
		return s
	}
	dp.Make, dp.Model, dp.AIOS, dp.Software = clean(res.Manufacturer), clean(res.Model), clean(res.OS), clean(res.Software)
	dp.AIType, dp.AIConfidence, dp.AIReason, dp.AIError = t, conf, clean(res.Reasoning), ""
	dp.AIName = ""
	if confident {
		dp.AIName = clean(res.SuggestedName)
	}
	label := strings.TrimSpace(dp.Make + " " + dp.Model)
	if dp.Make != "" && strings.HasPrefix(strings.ToLower(dp.Model), strings.ToLower(dp.Make)) {
		label = dp.Model
	}
	if label == "" {
		label = or(t, "unknown")
	}
	if conf != nil {
		label += fmt.Sprintf(" · %d%%", int(*conf*100))
	}
	e.S.AddEvent(model.Event{Site: site, MAC: mac, Kind: "identified", Detail: label})
	e.aiJobs.Store(k, &JobState{State: "done", Finished: model.Now()})
}

// Run starts background housekeeping: auto-identify, presence decay, pruning, security checks.
func (e *Engine) Run() {
	go e.securityLoop()
	if len(e.Cfg.Webhooks) > 0 {
		e.S.OnEvent(e.webhook)
	}
	go func() {
		time.Sleep(30 * time.Second)
		n := 0
		for {
			e.UpdatePresence()
			if e.Cfg.AI.Enabled() && e.Cfg.AIAuto {
				e.autoIdentify()
			}
			if n++; n%60 == 0 {
				e.S.Prune(e.Cfg.RetentionDays)
			}
			time.Sleep(60 * time.Second)
		}
	}()
}

func (e *Engine) autoIdentify() {
	cutoff := model.Now() - e.Cfg.AIAutoDelay
	var todo []model.Device
	e.S.RLock()
	for _, d := range e.S.Devices {
		if d.AIChecked == 0 && d.Online && d.FirstSeen < cutoff && e.siteFresh(e.S.Sites[d.Site]) {
			todo = append(todo, *d)
		}
	}
	e.S.RUnlock()
	sort.Slice(todo, func(i, j int) bool { return todo[i].FirstSeen < todo[j].FirstSeen })
	for i, d := range todo {
		if i >= e.Cfg.AIPerCycle {
			break
		}
		log.Printf("ai: identifying %s at %s", d.MAC, d.Site)
		e.Identify(d.Site, d.MAC, e.Cfg.AIAutoPortscan)
	}
}
