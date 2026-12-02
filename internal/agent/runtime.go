package agent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/mstras/lanlens/internal/ai"
	"github.com/mstras/lanlens/internal/core"
	"github.com/mstras/lanlens/internal/fp"
	"github.com/mstras/lanlens/internal/local"
	"github.com/mstras/lanlens/internal/model"
	"github.com/mstras/lanlens/internal/proto"
	"github.com/mstras/lanlens/internal/scan"
	"github.com/mstras/lanlens/internal/store"
	"github.com/mstras/lanlens/internal/web"
)

type Options struct {
	Dir      string
	Version  string
	Interval time.Duration
	Scanner  *scan.Scanner
	SimFile  string
	Net      *fp.NetMonitor
	Engine   core.Config // AI/alerts used only when not linked to a hub

	// Desktop hooks
	InstallService   func() error
	ServiceInstalled func() bool
}

type Runtime struct {
	opt   Options
	mu    sync.Mutex
	cfg   Config
	Eng   *core.Engine
	local *local.Runner
	up    *Uplink
}

func Start(opt Options) (*Runtime, error) {
	if opt.Dir == "" {
		opt.Dir = DefaultDir()
	}
	cfg, err := LoadConfig(opt.Dir)
	if err != nil {
		return nil, err
	}
	if cfg.SiteID == "" {
		b := make([]byte, 4)
		_, _ = rand.Read(b)
		cfg.SiteID = hex.EncodeToString(b)
		if cfg.SiteName == "" {
			cfg.SiteName, _ = os.Hostname()
		}
		if err := SaveConfig(opt.Dir, cfg); err != nil {
			return nil, err
		}
	}
	st, err := store.Open(filepath.Join(opt.Dir, "agent-state.json"))
	if err != nil {
		return nil, err
	}
	ecfg := opt.Engine
	ecfg.Role, ecfg.Version = "agent", opt.Version
	rt := &Runtime{opt: opt, cfg: cfg, Eng: core.New(ecfg, st)}
	rt.Eng.EnsureSite(cfg.SiteID, cfg.SiteName, true)
	rt.Eng.Exec = func(site string, job model.Job) (json.RawMessage, error) {
		if site != rt.siteID() {
			return nil, errors.New("this site isn't reachable from here; connect to the hub")
		}
		return rt.local.Exec(job)
	}
	rt.local = &local.Runner{Scanner: opt.Scanner, Interval: opt.Interval, Passive: true, SimFile: opt.SimFile, Net: opt.Net,
		OnSweep: func(sw model.Sweep) {
			rt.Eng.ApplySweep(rt.siteID(), sw)
			if up := rt.uplink(); up != nil {
				up.SendSweep(sw)
			}
		}}
	if cfg.Linked() {
		rt.startUplink()
	}
	rt.local.Start()
	rt.Eng.Run()
	return rt, nil
}

func (rt *Runtime) siteID() string { rt.mu.Lock(); defer rt.mu.Unlock(); return rt.cfg.SiteID }

func (rt *Runtime) uplink() *Uplink { rt.mu.Lock(); defer rt.mu.Unlock(); return rt.up }

// startUplink links to the hub; the hub then owns AI and alerts. Call without rt.mu held.
func (rt *Runtime) startUplink() {
	rt.mu.Lock()
	cfg := rt.cfg
	rt.mu.Unlock()
	rt.Eng.Cfg.AI, rt.Eng.Cfg.Alerts = ai.Config{}, nil
	up := &Uplink{HubURL: cfg.HubURL, Key: cfg.Key,
		Hello: func() proto.Hello {
			host, _ := os.Hostname()
			last := rt.local.Last()
			return proto.Hello{Version: rt.opt.Version, OS: runtime.GOOS + "/" + runtime.GOARCH, Host: host,
				Networks: last.Networks, Interval: int(rt.opt.Interval.Seconds()), Limited: last.Limited}
		},
		OnJob:   rt.local.Exec,
		OnMeta:  rt.applyMeta,
		OnReset: rt.local.ResetEvidence,
	}
	rt.mu.Lock()
	rt.up = up
	rt.mu.Unlock()
	up.Start()
}

// applyMeta stores hub-owned fields locally so the offline view still shows names and owners.
func (rt *Runtime) applyMeta(m *proto.Meta) {
	site := rt.siteID()
	s := rt.Eng.S
	s.Lock()
	defer s.Unlock()
	if st := s.Sites[site]; st != nil && m.SiteName != "" {
		st.Name = m.SiteName
	}
	for _, md := range m.Devices {
		d := s.Devices[store.Key(site, md.MAC)]
		if d == nil {
			continue
		}
		d.Name, d.Type, d.Notes, d.Known, d.Watched, d.OwnerID, d.Presence = md.Name, md.Type, md.Notes, md.Known, md.Watched, md.OwnerID, md.Presence
		d.Make, d.Model, d.Software, d.AIType, d.AIName, d.AIOS, d.AIConfidence, d.AIReason, d.AIChecked =
			md.Make, md.Model, md.Software, md.AIType, md.AIName, md.AIOS, md.AIConfidence, md.AIReason, md.AIChecked
	}
	s.People = map[int]*model.Person{}
	for i := range m.People {
		p := m.People[i]
		s.People[p.ID] = &p
	}
	s.Touch()
}

// Connect enrolls with a hub using a one-time token and links this site to it.
func (rt *Runtime) Connect(hubURL, token, name string) error {
	hubURL = strings.TrimRight(strings.TrimSpace(hubURL), "/")
	if !strings.HasPrefix(hubURL, "http://") && !strings.HasPrefix(hubURL, "https://") {
		hubURL = "https://" + hubURL
	}
	resp, err := Enroll(hubURL, token, name)
	if err != nil {
		return err
	}
	rt.mu.Lock()
	old := rt.cfg.SiteID
	if up := rt.up; up != nil {
		up.Stop()
		rt.up = nil
	}
	rt.cfg = Config{HubURL: hubURL, Key: resp.Key, SiteID: resp.SiteID, SiteName: resp.Name}
	cfg := rt.cfg
	rt.mu.Unlock()
	if err := SaveConfig(rt.opt.Dir, cfg); err != nil {
		return err
	}
	// re-key local history to the hub's site id
	s := rt.Eng.S
	s.Lock()
	if st := s.Sites[old]; st != nil {
		delete(s.Sites, old)
		st.ID, st.Name = resp.SiteID, resp.Name
		s.Sites[resp.SiteID] = st
	}
	for k, d := range s.Devices {
		if d.Site == old {
			delete(s.Devices, k)
			d.Site = resp.SiteID
			s.Devices[store.Key(resp.SiteID, d.MAC)] = d
		}
	}
	for i := range s.Events {
		if s.Events[i].Site == old {
			s.Events[i].Site = resp.SiteID
		}
	}
	s.Touch()
	s.Unlock()
	rt.startUplink()
	rt.local.Kick()
	return nil
}

func (rt *Runtime) Disconnect() error {
	rt.mu.Lock()
	if rt.up != nil {
		rt.up.Stop()
		rt.up = nil
	}
	rt.cfg.HubURL, rt.cfg.Key = "", ""
	cfg := rt.cfg
	rt.mu.Unlock()
	rt.Eng.Cfg.AI, rt.Eng.Cfg.Alerts = rt.opt.Engine.AI, rt.opt.Engine.Alerts
	return SaveConfig(rt.opt.Dir, cfg)
}

func (rt *Runtime) localStatus() map[string]any {
	rt.mu.Lock()
	cfg, up := rt.cfg, rt.up
	rt.mu.Unlock()
	last := rt.local.Last()
	out := map[string]any{
		"role": "agent", "version": rt.opt.Version, "site_id": cfg.SiteID, "site_name": cfg.SiteName,
		"linked": cfg.Linked(), "hub_url": cfg.HubURL, "dir": rt.opt.Dir, "privileged": isPrivileged(),
		"limited": last.Limited, "os": runtime.GOOS, "can_install_service": rt.opt.InstallService != nil,
		"service_installed": rt.opt.ServiceInstalled != nil && rt.opt.ServiceInstalled(),
	}
	if up != nil {
		out["uplink"] = up.Status()
	}
	return out
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Handler serves the app UI, the local control API, and /api/* (tunnelled to the hub when linked).
func (rt *Runtime) Handler(loopbackOnly bool) http.Handler {
	mux := http.NewServeMux()
	api := rt.Eng.Handler()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "app": "lanlens", "role": "agent"})
	})
	mux.HandleFunc("GET /api/local/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, rt.localStatus()) })
	mux.HandleFunc("POST /api/local/connect", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ HubURL, Token, Name string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.HubURL == "" || in.Token == "" {
			writeJSON(w, 400, map[string]string{"detail": "hub URL and token are required"})
			return
		}
		if err := rt.Connect(in.HubURL, in.Token, in.Name); err != nil {
			writeJSON(w, 400, map[string]string{"detail": err.Error()})
			return
		}
		writeJSON(w, 200, rt.localStatus())
	})
	mux.HandleFunc("POST /api/local/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if err := rt.Disconnect(); err != nil {
			writeJSON(w, 500, map[string]string{"detail": err.Error()})
			return
		}
		writeJSON(w, 200, rt.localStatus())
	})
	mux.HandleFunc("POST /api/local/install-service", func(w http.ResponseWriter, r *http.Request) {
		if rt.opt.InstallService == nil {
			writeJSON(w, 400, map[string]string{"detail": "run `lanlens service install` from a terminal"})
			return
		}
		if err := rt.opt.InstallService(); err != nil {
			writeJSON(w, 500, map[string]string{"detail": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		if up := rt.uplink(); up != nil && up.Connected() && r.Header.Get("X-LANLens-Local") == "" {
			if err := up.Tunnel(w, r); err != nil {
				writeJSON(w, 502, map[string]string{"detail": fmt.Sprintf("hub: %v", err)})
			}
			return
		}
		// Not linked (or hub unreachable): this app only shows its own network, no accounts.
		if r.URL.Path == "/api/auth/me" {
			rt.mu.Lock()
			linked := rt.cfg.Linked()
			rt.mu.Unlock()
			writeJSON(w, 200, map[string]any{"enabled": false, "offline": linked})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/auth/") || strings.HasPrefix(r.URL.Path, "/api/users") {
			writeJSON(w, 503, map[string]string{"detail": "accounts live on the hub; connect to it first"})
			return
		}
		api.ServeHTTP(w, r)
	})
	mux.Handle("/", web.Static())
	return web.Guard(mux, loopbackOnly)
}

func (rt *Runtime) Close() {
	if up := rt.uplink(); up != nil {
		up.Stop()
	}
	if err := rt.Eng.S.Save(); err != nil {
		log.Printf("save: %v", err)
	}
}
