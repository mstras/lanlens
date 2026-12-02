package core

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mstras/lanlens/internal/model"
	"github.com/mstras/lanlens/internal/scan"
	"github.com/mstras/lanlens/internal/store"
)

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func httpErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"detail": msg})
}

type deviceOut struct {
	model.Device
	SiteName  string    `json:"site_name"`
	SiteFresh bool      `json:"site_fresh"`
	PortCount int       `json:"port_count"`
	Job       *JobState `json:"job"`
	AIJob     *JobState `json:"ai_job"`
}

func (e *Engine) out(d *model.Device, withEvidence bool) deviceOut {
	cp := *d
	if withEvidence && d.Evidence != nil {
		cp.Evidence = make(map[string]any, len(d.Evidence))
		for k, v := range d.Evidence {
			cp.Evidence[k] = v
		}
	} else {
		cp.Evidence = nil
	}
	cp.Ports = append([]model.Port{}, d.Ports...)
	st := e.S.Sites[d.Site]
	o := deviceOut{Device: cp, PortCount: len(d.Ports), SiteFresh: e.siteFresh(st)}
	if st != nil {
		o.SiteName = st.Name
	}
	k := store.Key(d.Site, d.MAC)
	o.Job, o.AIJob = e.jobState(&e.jobs, k), e.jobState(&e.aiJobs, k)
	return o
}

func publicSite(s *model.Site, fresh bool) map[string]any {
	b, _ := json.Marshal(s)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	delete(m, "key_hash")
	m["enrolled"] = s.KeyHash != "" || s.Local
	m["fresh"] = fresh
	return m
}

// Handler returns the JSON API (mounted under /api/).
func (e *Engine) Handler() http.Handler {
	mux := http.NewServeMux()

	e.internetRoutes(mux)
	e.securityRoutes(mux)

	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		e.S.RLock()
		var sites []map[string]any
		for _, s := range e.S.Sites {
			sites = append(sites, publicSite(s, e.siteFresh(s)))
		}
		e.S.RUnlock()
		sort.Slice(sites, func(i, j int) bool {
			if sites[i]["local"] != sites[j]["local"] {
				return sites[i]["local"] == true
			}
			return fmt.Sprint(sites[i]["name"]) < fmt.Sprint(sites[j]["name"])
		})
		out := map[string]any{
			"role": e.Cfg.Role, "version": e.Cfg.Version, "sites": sites, "types": scan.Types,
			"alerts": len(e.Cfg.Alerts) > 0,
			"ai": map[string]any{"enabled": e.Cfg.AI.Enabled(), "provider": e.Cfg.AI.Provider,
				"model": e.Cfg.AI.ModelName(), "auto": e.Cfg.AIAuto, "auto_apply": true},
		}
		if e.ExtraStatus != nil {
			for k, v := range e.ExtraStatus() {
				out[k] = v
			}
		}
		writeJSON(w, 200, out)
	})

	mux.HandleFunc("GET /api/devices", func(w http.ResponseWriter, r *http.Request) {
		site := r.URL.Query().Get("site")
		e.S.RLock()
		out := []deviceOut{}
		for _, d := range e.S.Devices {
			if site == "" || d.Site == site {
				out = append(out, e.out(d, false))
			}
		}
		e.S.RUnlock()
		writeJSON(w, 200, out)
	})

	getDev := func(w http.ResponseWriter, r *http.Request) (*model.Device, bool) {
		d := e.S.Devices[store.Key(r.PathValue("site"), strings.ToLower(r.PathValue("mac")))]
		if d == nil {
			httpErr(w, 404, "device not found")
			return nil, false
		}
		return d, true
	}

	detail := func(w http.ResponseWriter, site, mac string) {
		e.S.RLock()
		defer e.S.RUnlock()
		d := e.S.Devices[store.Key(site, mac)]
		if d == nil {
			httpErr(w, 404, "device not found")
			return
		}
		o := e.out(d, true)
		var evs []model.Event
		for i := len(e.S.Events) - 1; i >= 0 && len(evs) < 100; i-- {
			if ev := e.S.Events[i]; ev.Site == site && ev.MAC == mac {
				evs = append(evs, ev)
			}
		}
		writeJSON(w, 200, map[string]any{"device": o, "events": evs, "uptime_7d": e.uptime(d)})
	}

	mux.HandleFunc("GET /api/devices/{site}/{mac}", func(w http.ResponseWriter, r *http.Request) {
		detail(w, r.PathValue("site"), strings.ToLower(r.PathValue("mac")))
	})

	mux.HandleFunc("PATCH /api/devices/{site}/{mac}", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			httpErr(w, 400, "bad json")
			return
		}
		e.S.Lock()
		d, ok := getDev(w, r)
		if !ok {
			e.S.Unlock()
			return
		}
		targets := []*model.Device{d}
		if !d.Randomized { // same physical device seen at other sites
			for _, o := range e.S.Devices {
				if o.MAC == d.MAC && o != d {
					targets = append(targets, o)
				}
			}
		}
		var errMsg string
		for k, raw := range body {
			for i, t := range targets {
				shared := i == 0 || (k != "known" && k != "watched")
				if !shared {
					continue
				}
				switch k {
				case "name":
					_ = json.Unmarshal(raw, &t.Name)
				case "notes":
					_ = json.Unmarshal(raw, &t.Notes)
				case "type":
					var s string
					_ = json.Unmarshal(raw, &s)
					if s != "" && !scan.ValidType(s) {
						errMsg = "bad type"
					} else {
						t.Type = s
					}
				case "known":
					_ = json.Unmarshal(raw, &t.Known)
				case "watched":
					_ = json.Unmarshal(raw, &t.Watched)
				case "owner_id":
					var id *int
					_ = json.Unmarshal(raw, &id)
					if id == nil || *id == 0 {
						t.OwnerID = 0
					} else if e.S.People[*id] == nil {
						errMsg = "no such person"
					} else {
						t.OwnerID = *id
					}
				case "presence":
					var p *bool
					_ = json.Unmarshal(raw, &p)
					t.Presence = p
				}
			}
		}
		e.S.Touch()
		site, mac := d.Site, d.MAC
		e.S.Unlock()
		if errMsg != "" {
			httpErr(w, 400, errMsg)
			return
		}
		e.UpdatePresence()
		detail(w, site, mac)
	})

	mux.HandleFunc("DELETE /api/devices/{site}/{mac}", func(w http.ResponseWriter, r *http.Request) {
		e.S.Lock()
		defer e.S.Unlock()
		d, ok := getDev(w, r)
		if !ok {
			return
		}
		delete(e.S.Devices, store.Key(d.Site, d.MAC))
		kept := e.S.Events[:0]
		for _, ev := range e.S.Events {
			if !(ev.Site == d.Site && ev.MAC == d.MAC) {
				kept = append(kept, ev)
			}
		}
		e.S.Events = kept
		e.S.Touch()
		writeJSON(w, 200, map[string]bool{"ok": true})
	})

	mux.HandleFunc("POST /api/devices/known-all", func(w http.ResponseWriter, r *http.Request) {
		site := r.URL.Query().Get("site")
		e.S.Lock()
		for _, d := range e.S.Devices {
			if site == "" || d.Site == site {
				d.Known = true
			}
		}
		e.S.Touch()
		e.S.Unlock()
		writeJSON(w, 200, map[string]bool{"ok": true})
	})

	mux.HandleFunc("POST /api/devices/{site}/{mac}/portscan", func(w http.ResponseWriter, r *http.Request) {
		if err := e.StartPortScan(r.PathValue("site"), strings.ToLower(r.PathValue("mac")), r.URL.Query().Get("deep") == "true", 0); err != nil {
			httpErr(w, 404, err.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"state": "running"})
	})

	runSync := func(w http.ResponseWriter, r *http.Request, kind string) {
		site, mac := r.PathValue("site"), strings.ToLower(r.PathValue("mac"))
		d, ok := e.device(site, mac)
		if !ok {
			httpErr(w, 404, "device not found")
			return
		}
		if e.Exec == nil {
			httpErr(w, 503, "no executor")
			return
		}
		raw, err := e.Exec(site, model.Job{Kind: kind, MAC: mac, IP: d.IP})
		if err != nil {
			httpErr(w, 502, err.Error())
			return
		}
		if kind == "wake" {
			e.S.Lock()
			e.S.AddEvent(model.Event{Site: site, MAC: mac, Kind: "wake", Detail: "magic packet sent"})
			e.S.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}
	mux.HandleFunc("POST /api/devices/{site}/{mac}/ping", func(w http.ResponseWriter, r *http.Request) { runSync(w, r, "ping") })
	mux.HandleFunc("POST /api/devices/{site}/{mac}/wake", func(w http.ResponseWriter, r *http.Request) { runSync(w, r, "wake") })

	mux.HandleFunc("POST /api/devices/{site}/{mac}/identify", func(w http.ResponseWriter, r *http.Request) {
		site, mac := r.PathValue("site"), strings.ToLower(r.PathValue("mac"))
		if _, ok := e.device(site, mac); !ok {
			httpErr(w, 404, "device not found")
			return
		}
		if err := e.StartIdentify(site, mac); err != nil {
			httpErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"state": "running"})
	})

	mux.HandleFunc("POST /api/identify-all", func(w http.ResponseWriter, r *http.Request) {
		if !e.Cfg.AI.Enabled() {
			httpErr(w, 400, "AI is not configured")
			return
		}
		site, force := r.URL.Query().Get("site"), r.URL.Query().Get("force") == "true"
		var todo [][2]string
		e.S.RLock()
		for _, d := range e.S.Devices {
			if d.Online && (site == "" || d.Site == site) && (force || d.AIChecked == 0) {
				todo = append(todo, [2]string{d.Site, d.MAC})
			}
		}
		e.S.RUnlock()
		for _, t := range todo {
			_ = e.StartIdentify(t[0], t[1])
		}
		writeJSON(w, 200, map[string]int{"queued": len(todo)})
	})

	mux.HandleFunc("POST /api/scan", func(w http.ResponseWriter, r *http.Request) {
		site := r.URL.Query().Get("site")
		var ids []string
		e.S.RLock()
		for id, s := range e.S.Sites {
			if (site == "" || id == site) && (s.Local || s.Connected) {
				ids = append(ids, id)
			}
		}
		e.S.RUnlock()
		for _, id := range ids {
			go func(id string) { _, _ = e.Exec(id, model.Job{Kind: "scan"}) }(id)
		}
		writeJSON(w, 200, map[string]any{"started": ids})
	})

	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 || limit > 1000 {
			limit = 200
		}
		type evOut struct {
			model.Event
			Name        string `json:"name,omitempty"`
			SiteName    string `json:"site_name,omitempty"`
			PersonName  string `json:"person_name,omitempty"`
			PersonEmoji string `json:"person_emoji,omitempty"`
		}
		e.S.RLock()
		out := []evOut{}
		for i := len(e.S.Events) - 1; i >= 0 && len(out) < limit; i-- {
			ev := e.S.Events[i]
			if (q.Get("site") != "" && ev.Site != q.Get("site")) || (q.Get("kind") != "" && ev.Kind != q.Get("kind")) {
				continue
			}
			o := evOut{Event: ev}
			if d := e.S.Devices[store.Key(ev.Site, ev.MAC)]; d != nil {
				o.Name = d.Label()
			}
			if s := e.S.Sites[ev.Site]; s != nil {
				o.SiteName = s.Name
			}
			if p := e.S.People[ev.PersonID]; p != nil {
				o.PersonName, o.PersonEmoji = p.Name, p.Emoji
			}
			out = append(out, o)
		}
		e.S.RUnlock()
		writeJSON(w, 200, out)
	})

	// ----- people -----
	mux.HandleFunc("GET /api/people", func(w http.ResponseWriter, r *http.Request) {
		type pOut struct {
			model.Person
			DeviceCount  int                `json:"device_count"`
			OnlineCount  int                `json:"online_count"`
			TrackedCount int                `json:"tracked_count"`
			LastSeen     float64            `json:"last_seen,omitempty"`
			SiteName     string             `json:"site_name,omitempty"`
			TimeToday    map[string]float64 `json:"time_today"`
			Time7d       map[string]float64 `json:"time_7d"`
		}
		e.S.RLock()
		out := []pOut{}
		for _, p := range e.S.People {
			o := pOut{Person: *p}
			for _, d := range e.S.Devices {
				if d.OwnerID != p.ID {
					continue
				}
				o.DeviceCount++
				if d.Online && e.siteFresh(e.S.Sites[d.Site]) {
					o.OnlineCount++
				}
				if tracks(d) {
					o.TrackedCount++
					o.LastSeen = max(o.LastSeen, d.LastSeen)
				}
			}
			if s := e.S.Sites[p.SiteID]; s != nil {
				o.SiteName = s.Name
			}
			y, m, d := time.Now().Date()
			midnight := float64(time.Date(y, m, d, 0, 0, 0, 0, time.Local).Unix())
			o.TimeToday, o.Time7d = e.timeAtSites(p, midnight), e.timeAtSites(p, model.Now()-7*86400)
			out = append(out, o)
		}
		e.S.RUnlock()
		sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
		writeJSON(w, 200, out)
	})

	type personIn struct {
		Name   *string `json:"name"`
		Emoji  *string `json:"emoji"`
		Color  *string `json:"color"`
		Notify *bool   `json:"notify"`
	}
	apply := func(p *model.Person, in personIn) {
		if in.Name != nil {
			p.Name = strings.TrimSpace(*in.Name)
		}
		if in.Emoji != nil {
			p.Emoji = *in.Emoji
		}
		if in.Color != nil {
			p.Color = *in.Color
		}
		if in.Notify != nil {
			p.Notify = *in.Notify
		}
	}
	mux.HandleFunc("POST /api/people", func(w http.ResponseWriter, r *http.Request) {
		var in personIn
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Name == nil || strings.TrimSpace(*in.Name) == "" {
			httpErr(w, 400, "name required")
			return
		}
		e.S.Lock()
		p := &model.Person{ID: e.S.NextPerson}
		e.S.NextPerson++
		apply(p, in)
		e.S.People[p.ID] = p
		e.S.Touch()
		cp := *p
		e.S.Unlock()
		writeJSON(w, 200, cp)
	})
	mux.HandleFunc("PATCH /api/people/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		var in personIn
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Name != nil && strings.TrimSpace(*in.Name) == "" {
			httpErr(w, 400, "name required")
			return
		}
		e.S.Lock()
		p := e.S.People[id]
		if p == nil {
			e.S.Unlock()
			httpErr(w, 404, "person not found")
			return
		}
		apply(p, in)
		e.S.Touch()
		cp := *p
		e.S.Unlock()
		writeJSON(w, 200, cp)
	})
	mux.HandleFunc("DELETE /api/people/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		e.S.Lock()
		delete(e.S.People, id)
		for _, d := range e.S.Devices {
			if d.OwnerID == id {
				d.OwnerID = 0
			}
		}
		e.S.Touch()
		e.S.Unlock()
		writeJSON(w, 200, map[string]bool{"ok": true})
	})

	// ----- sites -----
	mux.HandleFunc("POST /api/sites", func(w http.ResponseWriter, r *http.Request) {
		if e.CreateSite == nil {
			httpErr(w, 400, "sites can only be added on the hub")
			return
		}
		var in struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if strings.TrimSpace(in.Name) == "" {
			httpErr(w, 400, "name required")
			return
		}
		st, tok, err := e.CreateSite(strings.TrimSpace(in.Name))
		if err != nil {
			httpErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"site": publicSite(st, false), "token": tok})
	})
	mux.HandleFunc("PATCH /api/sites/{id}", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		e.S.Lock()
		defer e.S.Unlock()
		st := e.S.Sites[r.PathValue("id")]
		if st == nil || strings.TrimSpace(in.Name) == "" {
			httpErr(w, 400, "unknown site or empty name")
			return
		}
		st.Name = strings.TrimSpace(in.Name)
		e.S.Touch()
		writeJSON(w, 200, publicSite(st, e.siteFresh(st)))
	})
	mux.HandleFunc("DELETE /api/sites/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		e.S.Lock()
		st := e.S.Sites[id]
		if st == nil || st.Local {
			e.S.Unlock()
			httpErr(w, 400, "can't remove this site")
			return
		}
		delete(e.S.Sites, id)
		for k, d := range e.S.Devices {
			if d.Site == id {
				delete(e.S.Devices, k)
			}
		}
		e.S.Touch()
		e.S.Unlock()
		if e.DeleteSite != nil {
			e.DeleteSite(id)
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})

	mux.HandleFunc("GET /api/export.csv", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", "attachment; filename=lanlens-devices.csv")
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"site", "mac", "ip", "name", "ai_name", "hostname", "vendor", "make", "model", "os", "software",
			"type", "owner", "known", "watched", "online", "first_seen", "last_seen", "notes"})
		e.S.RLock()
		var ds []*model.Device
		for _, d := range e.S.Devices {
			ds = append(ds, d)
		}
		sort.Slice(ds, func(i, j int) bool {
			if ds[i].Site != ds[j].Site {
				return ds[i].Site < ds[j].Site
			}
			return ipLess(ds[i].IP, ds[j].IP)
		})
		for _, d := range ds {
			owner, site := "", d.Site
			if p := e.S.People[d.OwnerID]; p != nil {
				owner = p.Name
			}
			if s := e.S.Sites[d.Site]; s != nil {
				site = s.Name
			}
			_ = cw.Write([]string{site, d.MAC, d.IP, d.Name, d.AIName, d.Hostname, d.Vendor, d.Make, d.Model, d.AIOS, d.Software,
				d.EffectiveType(), owner, fmt.Sprint(d.Known), fmt.Sprint(d.Watched), fmt.Sprint(d.Online),
				fmt.Sprintf("%.0f", d.FirstSeen), fmt.Sprintf("%.0f", d.LastSeen), d.Notes})
		}
		e.S.RUnlock()
		cw.Flush()
	})

	return mux
}

func ipLess(a, b string) bool {
	x, y := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if x == nil || y == nil {
		return a < b
	}
	for i := 0; i < 4; i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return false
}

// uptime over the last 7 days from online/offline events (call with read lock held).
func (e *Engine) uptime(d *model.Device) *float64 {
	now := model.Now()
	since := now - 7*86400
	start := max(since, d.FirstSeen)
	if now-start < 60 {
		return nil
	}
	on := false
	t := start
	up := 0.0
	for _, ev := range e.S.Events {
		if ev.Site != d.Site || ev.MAC != d.MAC || (ev.Kind != "new" && ev.Kind != "online" && ev.Kind != "offline") {
			continue
		}
		if ev.TS <= start {
			on = ev.Kind != "offline"
			continue
		}
		if on {
			up += ev.TS - t
		}
		on, t = ev.Kind != "offline", ev.TS
	}
	if on {
		up += now - t
	}
	v := float64(int(1000*up/(now-start))) / 10
	return &v
}
