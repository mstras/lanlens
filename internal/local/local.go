// Package local runs discovery on the network this process is attached to and executes jobs there.
package local

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	mrand "math/rand/v2"
	"os"
	"sync"
	"time"

	"github.com/mstras/lanlens/internal/fp"
	"github.com/mstras/lanlens/internal/model"
	"github.com/mstras/lanlens/internal/scan"
)

type Runner struct {
	Scanner  *scan.Scanner
	Interval time.Duration
	Passive  bool   // mDNS + SSDP browsing
	SimFile  string // LANLENS_SIMULATE: JSON file describing a fake network (demo / testing)
	OnSweep  func(model.Sweep)
	Net      *fp.NetMonitor // internet health (optional)

	mdns *fp.MDNS
	ssdp *fp.SSDP
	kick chan struct{}
	mu   sync.Mutex
	sent map[string]string // mac|source -> hash of evidence last attached
	last model.Sweep
}

func (r *Runner) Start() {
	r.kick = make(chan struct{}, 1)
	r.sent = map[string]string{}
	if r.Interval == 0 {
		r.Interval = 2 * time.Minute
	}
	if r.Passive && r.SimFile == "" {
		r.mdns, r.ssdp = fp.NewMDNS(), fp.NewSSDP()
		go r.mdns.Run()
		go r.ssdp.Run()
	}
	if r.Net != nil {
		if r.SimFile != "" {
			r.Net.Probe = r.simProbe
			r.Net.Speed = r.simSpeed
		}
		go r.Net.Run()
	}
	go func() {
		for {
			sw := r.sweep()
			if r.Net != nil {
				sw.Net, sw.Outages, sw.Speed = r.Net.Drain()
			}
			r.mu.Lock()
			r.last = sw
			r.mu.Unlock()
			if r.OnSweep != nil {
				r.OnSweep(sw)
			}
			select {
			case <-r.kick:
			case <-time.After(r.Interval):
			}
		}
	}()
}

// ResetEvidence makes the next sweep carry all evidence again (e.g. after reconnecting to the hub).
func (r *Runner) ResetEvidence() {
	r.mu.Lock()
	r.sent = map[string]string{}
	r.mu.Unlock()
}

func (r *Runner) Kick() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

func (r *Runner) Last() model.Sweep {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

func hash(v any) string {
	b, _ := json.Marshal(v)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

func (r *Runner) sweep() model.Sweep {
	if r.SimFile != "" {
		return r.simSweep()
	}
	sw := r.Scanner.Sweep()
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range sw.Hosts {
		h := &sw.Hosts[i]
		ev := map[string]any{}
		if r.mdns != nil {
			if m := r.mdns.For(h.IP); m != nil {
				ev["mdns"] = m
				if h.Hostname == "" {
					h.Hostname = m.Host
				}
			}
		}
		if r.ssdp != nil {
			if s := r.ssdp.For(h.IP); s != nil {
				ev["ssdp"] = s
			}
		}
		for src, v := range ev {
			k, hv := h.MAC+"|"+src, hash(v)
			if r.sent[k] == hv {
				delete(ev, src)
				continue
			}
			r.sent[k] = hv
		}
		if len(ev) > 0 {
			// round-trip through JSON so local and remote engines see identical shapes
			b, _ := json.Marshal(ev)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			h.Evidence = m
		}
	}
	return sw
}

// Exec runs a job on this network.
func (r *Runner) Exec(job model.Job) (json.RawMessage, error) {
	switch job.Kind {
	case "scan":
		r.Kick()
		return json.RawMessage(`{"ok":true}`), nil
	case "portscan":
		if r.SimFile != "" {
			return r.simPorts(job.MAC)
		}
		return json.Marshal(fp.PortScan(job.IP, job.Deep, job.Top))
	case "speedtest":
		if r.Net == nil {
			return nil, fmt.Errorf("internet monitoring is disabled on this agent")
		}
		st, err := r.Net.SpeedTest()
		if err != nil && st.TS == 0 {
			return nil, err
		}
		return json.Marshal(st)
	case "secscan":
		if r.SimFile != "" {
			s, err := r.readSim()
			if err != nil {
				return nil, err
			}
			rep := s.Security
			rep.TS = model.Now()
			return json.Marshal(rep)
		}
		return json.Marshal(fp.SecurityScan())
	case "ping":
		if r.SimFile != "" {
			v := 3.2
			return json.Marshal(model.PingResult{Reachable: true, Min: &v, Avg: &v, Max: &v, Method: "simulated"})
		}
		return json.Marshal(fp.Ping(job.IP))
	case "wake":
		var bc []string
		for _, it := range r.Scanner.Targets() {
			bc = append(bc, scan.Broadcast(it.Net).String())
		}
		sent, err := fp.Wake(job.MAC, bc)
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"sent_to": sent})
	}
	return nil, fmt.Errorf("unknown job %q", job.Kind)
}

// ----- simulation -----

type simNet struct {
	Gateway  string                      `json:"gateway"`
	Networks []string                    `json:"networks"`
	Hosts    []model.Host                `json:"hosts"`
	Ports    map[string][]model.Port     `json:"ports"`
	HTTP     map[string][]map[string]any `json:"http"`
	Internet struct {
		Down      bool    `json:"down"`
		LatencyMs float64 `json:"latency_ms"`
		DownMbps  float64 `json:"down_mbps"`
		UpMbps    float64 `json:"up_mbps"`
		ISP       string  `json:"isp"`
		PublicIP  string  `json:"public_ip"`
	} `json:"internet"`
	Security model.SecurityReport `json:"security"`
}

func (r *Runner) simProbe() (bool, float64) {
	s, err := r.readSim()
	if err != nil {
		return false, 0
	}
	return !s.Internet.Down, s.Internet.LatencyMs
}

func (r *Runner) simSpeed() (model.SpeedTest, error) {
	s, err := r.readSim()
	if err != nil {
		return model.SpeedTest{}, err
	}
	time.Sleep(1500 * time.Millisecond)
	i := s.Internet
	j := func(v float64) float64 { return float64(int(v*(0.85+0.2*mrand.Float64())*10)) / 10 } // realistic variation
	return model.SpeedTest{DownMbps: j(i.DownMbps), UpMbps: j(i.UpMbps), LatencyMs: j(i.LatencyMs), ISP: i.ISP, PublicIP: i.PublicIP, Server: "simulated"}, nil
}

func (r *Runner) readSim() (simNet, error) {
	var s simNet
	b, err := os.ReadFile(r.SimFile)
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

func (r *Runner) simSweep() model.Sweep {
	s, err := r.readSim()
	sw := model.Sweep{TS: model.Now(), Duration: 0.4, Gateway: s.Gateway, Networks: s.Networks, Hosts: s.Hosts}
	if err != nil {
		log.Printf("simulate: %v", err)
		sw.Errors = []string{err.Error()}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range sw.Hosts {
		h := &sw.Hosts[i]
		for src, v := range h.Evidence {
			k, hv := h.MAC+"|"+src, hash(v)
			if r.sent[k] == hv {
				delete(h.Evidence, src)
			} else {
				r.sent[k] = hv
			}
		}
	}
	return sw
}

func (r *Runner) simPorts(mac string) (json.RawMessage, error) {
	s, err := r.readSim()
	if err != nil {
		return nil, err
	}
	time.Sleep(800 * time.Millisecond)
	p := s.Ports[mac]
	if p == nil {
		p = []model.Port{}
	}
	return json.Marshal(model.PortScanResult{Ports: p, HTTP: s.HTTP[mac]})
}
