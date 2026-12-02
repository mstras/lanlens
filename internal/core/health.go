package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/mstras/lanlens/internal/model"
)

func dur(sec float64) string {
	d := time.Duration(sec) * time.Second
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
}

// applyNet records a sweep's internet health (call with the store write lock held).
// Returns alerts to send after unlocking.
func (e *Engine) applyNet(st *model.Site, sw model.Sweep) (alerts [][2]string) {
	for _, s := range sw.Speed {
		s.Site = st.ID
		e.S.AddSpeed(s)
	}
	for _, o := range sw.Outages {
		o.Site = st.ID
		e.S.AddOutage(o)
		if st.DownLogged != o.Start {
			e.S.AddEvent(model.Event{TS: o.Start, Site: st.ID, Kind: "internet_down", Detail: "internet connection lost"})
		}
		st.DownLogged = 0
		d := dur(o.End - o.Start)
		e.S.AddEvent(model.Event{TS: o.End, Site: st.ID, Kind: "internet_up", Detail: "back after " + d})
		alerts = append(alerts, [2]string{"🌐 Internet back at " + st.Name,
			fmt.Sprintf("The internet at %s was down for %s (%s – %s).", st.Name, d,
				time.Unix(int64(o.Start), 0).Format("Jan 2 15:04"), time.Unix(int64(o.End), 0).Format("15:04"))})
	}
	if sw.Net != nil {
		if !sw.Net.Up && st.DownLogged != sw.Net.Since {
			e.S.AddEvent(model.Event{TS: sw.Net.Since, Site: st.ID, Kind: "internet_down", Detail: "internet connection lost"})
			st.DownLogged = sw.Net.Since
			alerts = append(alerts, [2]string{"🌐 Internet down at " + st.Name, "The internet connection at " + st.Name + " stopped responding."})
		}
		if st.Net != nil && sw.Net.ISP == "" {
			sw.Net.ISP, sw.Net.PublicIP = st.Net.ISP, st.Net.PublicIP
		}
		st.Net = sw.Net
	}
	if n := len(sw.Speed); n > 0 && st.Net != nil {
		if last := sw.Speed[n-1]; last.ISP != "" {
			st.Net.ISP, st.Net.PublicIP = last.ISP, last.PublicIP
		}
	}
	return alerts
}

// uptime returns the % of the window the site's internet was up (call with read lock held).
func (e *Engine) netUptime(site string, window float64) *float64 {
	now := model.Now()
	from := now - window
	st := e.S.Sites[site]
	if st == nil || st.Net == nil {
		return nil
	}
	from = max(from, st.Created)
	if now-from < 60 {
		return nil
	}
	down := 0.0
	for _, o := range e.S.Outages {
		if o.Site == site && o.End > from {
			down += o.End - max(o.Start, from)
		}
	}
	if !st.Net.Up && st.Net.Since > 0 {
		down += now - max(st.Net.Since, from)
	}
	v := float64(int(1000*(1-down/(now-from)))) / 10
	return &v
}

func (e *Engine) RunSpeedTest(site string) (model.SpeedTest, error) {
	raw, err := e.Exec(site, model.Job{Kind: "speedtest"})
	if err != nil {
		return model.SpeedTest{}, err
	}
	var st model.SpeedTest
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, err
	}
	st.Site = site
	e.S.Lock()
	e.S.AddSpeed(st)
	if s := e.S.Sites[site]; s != nil && s.Net != nil && st.ISP != "" {
		s.Net.ISP, s.Net.PublicIP = st.ISP, st.PublicIP
	}
	e.S.Unlock()
	return st, nil
}

func (e *Engine) internetRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/internet", func(w http.ResponseWriter, r *http.Request) {
		want := r.URL.Query().Get("site")
		e.S.RLock()
		defer e.S.RUnlock()
		out := []map[string]any{}
		for id, st := range e.S.Sites {
			if want != "" && id != want {
				continue
			}
			speeds := []model.SpeedTest{}
			for i := len(e.S.Speed) - 1; i >= 0 && len(speeds) < 120; i-- {
				if e.S.Speed[i].Site == id {
					speeds = append(speeds, e.S.Speed[i])
				}
			}
			outs := []model.Outage{}
			for i := len(e.S.Outages) - 1; i >= 0 && len(outs) < 50; i-- {
				if e.S.Outages[i].Site == id {
					outs = append(outs, e.S.Outages[i])
				}
			}
			out = append(out, map[string]any{"site": id, "site_name": st.Name, "fresh": e.siteFresh(st), "status": st.Net,
				"uptime_24h": e.netUptime(id, 86400), "uptime_7d": e.netUptime(id, 7*86400), "uptime_30d": e.netUptime(id, 30*86400),
				"speed": speeds, "outages": outs})
		}
		sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["site_name"]) < fmt.Sprint(out[j]["site_name"]) })
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("POST /api/sites/{id}/speedtest", func(w http.ResponseWriter, r *http.Request) {
		st, err := e.RunSpeedTest(r.PathValue("id"))
		if err != nil {
			httpErr(w, 502, err.Error())
			return
		}
		writeJSON(w, 200, st)
	})
}
