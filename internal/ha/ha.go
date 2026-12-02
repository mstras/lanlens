// Package ha publishes LANLens state to MQTT with Home Assistant auto-discovery: a device
// tracker per person (and per watched device), and per-site internet/device sensors.
package ha

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mstras/lanlens/internal/core"
	"github.com/mstras/lanlens/internal/model"
	"github.com/mstras/lanlens/internal/mqtt"
)

type Publisher struct {
	E         *core.Engine
	C         *mqtt.Client
	Discovery string // "homeassistant"
	Base      string // "lanlens"
	HomeSite  string // site id or name reported as "home"

	mu   sync.Mutex
	sent map[string]string // topic -> last payload (avoid re-publishing unchanged state)
}

var slugRe = regexp.MustCompile(`[^a-z0-9_]+`)

func slug(s string) string {
	return strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "_"), "_")
}

func (p *Publisher) pub(topic string, v any, retain bool, force bool) {
	var b []byte
	switch x := v.(type) {
	case string:
		b = []byte(x)
	default:
		b, _ = json.Marshal(v)
	}
	p.mu.Lock()
	if !force && p.sent[topic] == string(b) {
		p.mu.Unlock()
		return
	}
	p.sent[topic] = string(b)
	p.mu.Unlock()
	_ = p.C.Publish(topic, b, retain)
}

func (p *Publisher) Start() {
	p.sent = map[string]string{}
	p.C.WillTopic = p.Base + "/status"
	p.C.OnConnect = func() {
		p.mu.Lock()
		p.sent = map[string]string{}
		p.mu.Unlock()
		p.pub(p.Base+"/status", "online", true, true)
		p.Sync()
	}
	go p.C.Run()
	p.E.S.OnEvent(func(model.Event) { time.Sleep(200 * time.Millisecond); p.Sync() })
	go func() {
		for range time.Tick(60 * time.Second) {
			p.Sync()
		}
	}()
}

func (p *Publisher) avail() []map[string]string {
	return []map[string]string{{"topic": p.Base + "/status"}}
}

// Sync publishes discovery configs and current state (unchanged payloads are skipped).
func (p *Publisher) Sync() {
	if !p.C.Connected() {
		return
	}
	s := p.E.S
	s.RLock()
	sites := map[string]model.Site{}
	for id, st := range s.Sites {
		sites[id] = *st
	}
	var people []model.Person
	for _, x := range s.People {
		people = append(people, *x)
	}
	var watched []model.Device
	online := map[string]int{}
	for _, d := range s.Devices {
		if d.Online {
			online[d.Site]++
		}
		if d.Watched {
			watched = append(watched, *d)
		}
	}
	lastSpeed := map[string]model.SpeedTest{}
	for _, sp := range s.Speed {
		if sp.Error == "" {
			lastSpeed[sp.Site] = sp
		}
	}
	s.RUnlock()

	locName := func(site string) string {
		if site == "" {
			return "not_home"
		}
		st := sites[site]
		if site == p.HomeSite || strings.EqualFold(st.Name, p.HomeSite) {
			return "home"
		}
		return st.Name
	}
	peopleDev := map[string]any{"identifiers": []string{"lanlens_people"}, "name": "LANLens people", "manufacturer": "LANLens"}
	for _, x := range people {
		id := fmt.Sprintf("lanlens_person_%d", x.ID)
		st := fmt.Sprintf("%s/person/%d", p.Base, x.ID)
		p.pub(fmt.Sprintf("%s/device_tracker/%s/config", p.Discovery, id), map[string]any{
			"name": x.Name, "unique_id": id, "object_id": "lanlens_" + slug(x.Name), "state_topic": st + "/state",
			"json_attributes_topic": st + "/attributes", "source_type": "router", "payload_home": "home",
			"payload_not_home": "not_home", "availability": p.avail(), "device": peopleDev, "icon": "mdi:account"}, true, false)
		p.pub(st+"/state", locName(x.SiteID), true, false)
		p.pub(st+"/attributes", map[string]any{"site_id": x.SiteID, "site": sites[x.SiteID].Name}, true, false)
	}
	for _, d := range watched {
		id := "lanlens_dev_" + strings.ReplaceAll(d.MAC, ":", "") + "_" + slug(d.Site)
		st := fmt.Sprintf("%s/device/%s", p.Base, id)
		state := "not_home"
		if d.Online {
			state = locName(d.Site)
		}
		p.pub(fmt.Sprintf("%s/device_tracker/%s/config", p.Discovery, id), map[string]any{
			"name": d.Label(), "unique_id": id, "state_topic": st + "/state", "json_attributes_topic": st + "/attributes",
			"source_type": "router", "payload_home": "home", "payload_not_home": "not_home", "availability": p.avail(),
			"device": map[string]any{"identifiers": []string{"lanlens_site_" + slug(d.Site)}, "name": "LANLens " + sites[d.Site].Name, "manufacturer": "LANLens"}}, true, false)
		p.pub(st+"/state", state, true, false)
		p.pub(st+"/attributes", map[string]any{"ip": d.IP, "mac": d.MAC, "vendor": d.Vendor, "site": sites[d.Site].Name}, true, false)
	}
	for id, st := range sites {
		dev := map[string]any{"identifiers": []string{"lanlens_site_" + slug(id)}, "name": "LANLens " + st.Name, "manufacturer": "LANLens"}
		base := fmt.Sprintf("%s/site/%s", p.Base, slug(id))
		obj := "lanlens_" + slug(st.Name)
		sensor := func(kind, key, name, unit, class, icon string, val any) {
			uid := fmt.Sprintf("lanlens_%s_%s", slug(id), key)
			cfg := map[string]any{"name": name, "unique_id": uid, "object_id": obj + "_" + key, "state_topic": base + "/" + key,
				"availability": p.avail(), "device": dev}
			if unit != "" {
				cfg["unit_of_measurement"] = unit
				cfg["state_class"] = "measurement"
			}
			if class != "" {
				cfg["device_class"] = class
			}
			if icon != "" {
				cfg["icon"] = icon
			}
			p.pub(fmt.Sprintf("%s/%s/%s/config", p.Discovery, kind, uid), cfg, true, false)
			p.pub(base+"/"+key, fmt.Sprint(val), true, false)
		}
		if st.Net != nil && st.Net.Known {
			sensor("binary_sensor", "internet", "Internet", "", "connectivity", "", map[bool]string{true: "ON", false: "OFF"}[st.Net.Up])
			if st.Net.LatencyMs != nil {
				sensor("sensor", "latency", "Internet latency", "ms", "", "mdi:timer-outline", *st.Net.LatencyMs)
			}
		}
		if sp, ok := lastSpeed[id]; ok {
			sensor("sensor", "download", "Download speed", "Mbit/s", "data_rate", "", sp.DownMbps)
			sensor("sensor", "upload", "Upload speed", "Mbit/s", "data_rate", "", sp.UpMbps)
		}
		sensor("sensor", "devices_online", "Devices online", "", "", "mdi:lan-connect", online[id])
	}
}
