package core

import "github.com/mstras/lanlens/internal/model"

// timeAtSites sums how long a person spent at each site since `from`, from their arrive/leave
// events (call with read lock held).
func (e *Engine) timeAtSites(p *model.Person, from float64) map[string]float64 {
	out := map[string]float64{}
	cur, t := "", from
	known := false
	for _, ev := range e.S.Events {
		if ev.PersonID != p.ID || (ev.Kind != "arrived" && ev.Kind != "left") {
			continue
		}
		next := ""
		if ev.Kind == "arrived" {
			next = ev.Site
		}
		if ev.TS <= from {
			cur, known = next, true
			continue
		}
		if !known && ev.Kind == "left" {
			cur = ev.Site // was there before the window started
		}
		known = true
		if cur != "" {
			out[cur] += ev.TS - max(t, from)
		}
		cur, t = next, ev.TS
	}
	if !known {
		// no arrive/leave events yet: they've been where they are since tracking began
		cur, t = p.SiteID, max(from, p.Changed)
		if p.Changed == 0 {
			t = model.Now()
		}
	}
	if cur != "" && cur == p.SiteID {
		out[cur] += model.Now() - max(t, from)
	}
	return out
}
