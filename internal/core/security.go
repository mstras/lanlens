package core

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/mstras/lanlens/internal/model"
	"github.com/mstras/lanlens/internal/store"
)

type risk struct{ sev, title, why string }

var riskyPorts = map[int]risk{
	23:    {"high", "Telnet is open", "Unencrypted remote login; often a factory backdoor on cheap devices."},
	2375:  {"high", "Docker API without TLS", "Anyone on the network can control this host's containers."},
	5555:  {"high", "Android debugging (ADB) is open", "Gives full control of the device to anyone on the network."},
	6379:  {"high", "Redis is reachable", "Redis usually has no password and can be abused to run code."},
	27017: {"medium", "MongoDB is reachable", "Databases exposed to the whole network are frequently left without auth."},
	9200:  {"medium", "Elasticsearch is reachable", "Often runs without authentication."},
	11211: {"medium", "Memcached is reachable", "No authentication; can leak cached data."},
	21:    {"medium", "FTP is open", "Passwords and files travel unencrypted."},
	3389:  {"medium", "Remote Desktop is open", "A common brute-force target; make sure it's intended."},
	5900:  {"medium", "VNC is open", "Screen sharing, frequently weakly protected."},
	7547:  {"medium", "TR-069 management port is open", "ISP remote-management protocol with a history of router exploits."},
	445:   {"low", "Windows file sharing (SMB) is open", "Fine on a trusted LAN; keep it patched."},
	1883:  {"low", "MQTT without TLS", "Messages and credentials are unencrypted."},
}

// findings computes security findings for a site (call with read lock held).
func (e *Engine) findings(site string) []model.Finding {
	var out []model.Finding
	st := e.S.Sites[site]
	for _, d := range e.S.Devices {
		if d.Site != site {
			continue
		}
		has := map[int]bool{}
		for _, p := range d.Ports {
			has[p.Port] = true
			if rk, ok := riskyPorts[p.Port]; ok {
				out = append(out, model.Finding{Key: fmt.Sprintf("port|%s|%d", d.MAC, p.Port), Severity: rk.sev, Title: rk.title,
					Detail: fmt.Sprintf("%s (%s) port %d. %s", d.Label(), d.IP, p.Port, rk.why), Site: site, MAC: d.MAC})
			}
		}
		if d.IsGateway && has[80] && !has[443] {
			out = append(out, model.Finding{Key: "gw-http|" + d.MAC, Severity: "low", Title: "Router admin page uses plain HTTP",
				Detail: "The router's web interface at " + d.IP + " doesn't offer HTTPS, so its password crosses the network unencrypted.", Site: site, MAC: d.MAC})
		}
	}
	if st != nil && st.Security != nil {
		r := st.Security
		if r.DNSHijack {
			out = append(out, model.Finding{Key: "dns-hijack", Severity: "high", Title: "DNS answers look tampered with",
				Detail: r.DNSDetail + ". Check the router's DNS settings for unexpected servers.", Site: site})
		}
		if r.NXRedirect {
			out = append(out, model.Finding{Key: "nx-redirect", Severity: "low", Title: "Unknown domains are redirected",
				Detail: "Typos resolve to an ISP/advertising page instead of failing. " + r.DNSDetail, Site: site})
		}
		if r.UPnP {
			out = append(out, model.Finding{Key: "upnp", Severity: "info", Title: "UPnP is enabled on the router",
				Detail: "Devices can open ports to the internet on their own. Disable it in the router if nothing needs it.", Site: site})
		}
		for _, m := range r.Mappings {
			who := m.InternalIP
			for _, d := range e.S.Devices {
				if d.Site == site && d.IP == m.InternalIP {
					who = d.Label() + " (" + d.IP + ")"
				}
			}
			sev := "medium"
			if !m.Enabled {
				sev = "low"
			}
			out = append(out, model.Finding{Key: fmt.Sprintf("upnp-map|%s|%d|%s", m.InternalIP, m.ExternalPort, m.Protocol), Severity: sev,
				Title:  fmt.Sprintf("Port %d/%s is forwarded to the internet", m.ExternalPort, m.Protocol),
				Detail: fmt.Sprintf("Opened via UPnP to %s:%d%s.", who, m.InternalPort, map[bool]string{true: " (" + m.Description + ")", false: ""}[m.Description != ""]), Site: site})
		}
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}
	sort.Slice(out, func(i, j int) bool {
		if rank[out[i].Severity] != rank[out[j].Severity] {
			return rank[out[i].Severity] < rank[out[j].Severity]
		}
		return out[i].Title < out[j].Title
	})
	return out
}

func score(fs []model.Finding) int {
	s := 100
	for _, f := range fs {
		s -= map[string]int{"high": 25, "medium": 10, "low": 3}[f.Severity]
	}
	return max(0, s)
}

// SecurityCheck runs the router checks on a site's agent, port-scans devices that haven't
// been scanned for a day, and alerts on new high-severity findings.
func (e *Engine) SecurityCheck(site string) error {
	raw, err := e.Exec(site, model.Job{Kind: "secscan"})
	if err != nil {
		return err
	}
	var rep model.SecurityReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return err
	}
	e.S.Lock()
	st := e.S.Sites[site]
	if st == nil {
		e.S.Unlock()
		return fmt.Errorf("unknown site")
	}
	st.Security, st.SecChecked = &rep, model.Now()
	var stale []string
	for _, d := range e.S.Devices {
		if d.Site == site && d.Online && model.Now()-d.PortsScanned > 86400 {
			stale = append(stale, d.MAC)
		}
	}
	e.S.Touch()
	e.S.Unlock()
	for i, mac := range stale {
		if i >= 64 {
			break
		}
		e.jobs.Store(store.Key(site, mac), &JobState{State: "running", Started: model.Now()})
		_ = e.portScan(site, mac, false, 0)
	}
	e.S.Lock()
	fs := e.findings(site)
	prev := map[string]bool{}
	for _, k := range st.SecHighKeys {
		prev[k] = true
	}
	var keys []string
	var fresh []model.Finding
	for _, f := range fs {
		if f.Severity == "high" {
			keys = append(keys, f.Key)
			if !prev[f.Key] {
				fresh = append(fresh, f)
			}
		}
	}
	st.SecHighKeys = keys
	name := st.Name
	e.S.AddEvent(model.Event{Site: site, Kind: "security", Detail: fmt.Sprintf("security check: score %d, %d finding(s)", score(fs), len(fs))})
	e.S.Unlock()
	if len(fresh) > 0 {
		var lines []string
		for _, f := range fresh {
			lines = append(lines, "• "+f.Title+": "+f.Detail)
		}
		e.alert(fmt.Sprintf("🛡️ %d new security issue(s) at %s", len(fresh), name), strings.Join(lines, "\n"))
	}
	return nil
}

func (e *Engine) securityLoop() {
	every := e.Cfg.SecurityEvery
	if every <= 0 {
		return
	}
	time.Sleep(2 * time.Minute)
	for {
		var due []string
		e.S.RLock()
		for id, st := range e.S.Sites {
			if (st.Local || st.Connected) && model.Now()-st.SecChecked > every.Seconds() {
				due = append(due, id)
			}
		}
		e.S.RUnlock()
		for _, id := range due {
			if err := e.SecurityCheck(id); err != nil {
				log.Printf("security check %s: %v", id, err)
				e.S.Lock()
				if st := e.S.Sites[id]; st != nil {
					st.SecChecked = model.Now() - every.Seconds() + 3600 // retry in an hour
				}
				e.S.Unlock()
			}
		}
		time.Sleep(10 * time.Minute)
	}
}

func (e *Engine) securityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/security", func(w http.ResponseWriter, r *http.Request) {
		want := r.URL.Query().Get("site")
		e.S.RLock()
		defer e.S.RUnlock()
		out := []map[string]any{}
		for id, st := range e.S.Sites {
			if want != "" && id != want {
				continue
			}
			fs := e.findings(id)
			if fs == nil {
				fs = []model.Finding{}
			}
			out = append(out, map[string]any{"site": id, "site_name": st.Name, "score": score(fs), "findings": fs,
				"report": st.Security, "checked": st.SecChecked, "fresh": e.siteFresh(st), "running": e.secRunning(id)})
		}
		sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["site_name"]) < fmt.Sprint(out[j]["site_name"]) })
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("POST /api/sites/{id}/security-check", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if _, busy := e.secJobs.LoadOrStore(id, true); busy {
			writeJSON(w, 200, map[string]string{"state": "running"})
			return
		}
		go func() {
			defer e.secJobs.Delete(id)
			if err := e.SecurityCheck(id); err != nil {
				log.Printf("security check %s: %v", id, err)
			}
		}()
		writeJSON(w, 200, map[string]string{"state": "running"})
	})
}

func (e *Engine) secRunning(id string) bool { _, ok := e.secJobs.Load(id); return ok }
