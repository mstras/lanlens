package core

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/mstras/lanlens/internal/model"
	"github.com/mstras/lanlens/internal/store"
)

var hookClient = &http.Client{Timeout: 10 * time.Second}

// webhook POSTs every event, with its device/person/site resolved, to each WEBHOOK_URLS target.
func (e *Engine) webhook(ev model.Event) {
	payload := map[string]any{"event": ev}
	e.S.RLock()
	if st := e.S.Sites[ev.Site]; st != nil {
		payload["site"] = map[string]any{"id": st.ID, "name": st.Name}
	}
	if d := e.S.Devices[store.Key(ev.Site, ev.MAC)]; d != nil {
		payload["device"] = map[string]any{"mac": d.MAC, "ip": d.IP, "name": d.Label(), "vendor": d.Vendor,
			"type": d.EffectiveType(), "make": d.Make, "model": d.Model, "online": d.Online, "owner_id": d.OwnerID}
	}
	if p := e.S.People[ev.PersonID]; p != nil {
		payload["person"] = map[string]any{"id": p.ID, "name": p.Name, "site_id": p.SiteID}
	}
	e.S.RUnlock()
	b, _ := json.Marshal(payload)
	for _, u := range e.Cfg.Webhooks {
		req, err := http.NewRequest("POST", u, bytes.NewReader(b))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "LANLens")
		if resp, err := hookClient.Do(req); err != nil {
			log.Printf("webhook: %v", err)
		} else {
			resp.Body.Close()
		}
	}
}
