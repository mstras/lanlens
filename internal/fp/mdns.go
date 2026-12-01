package fp

import (
	"net"
	"strings"
	"sync"
	"time"
)

var defaultServiceTypes = []string{
	"_device-info._tcp", "_airplay._tcp", "_raop._tcp", "_googlecast._tcp", "_ipp._tcp", "_ipps._tcp",
	"_printer._tcp", "_pdl-datastream._tcp", "_hap._tcp", "_hap._udp", "_sonos._tcp", "_spotify-connect._tcp",
	"_smb._tcp", "_afpovertcp._tcp", "_ssh._tcp", "_http._tcp", "_workstation._tcp", "_companion-link._tcp",
	"_amzn-wplay._tcp", "_matter._tcp", "_androidtvremote2._tcp", "_esphomelib._tcp", "_home-assistant._tcp",
	"_nvstream._tcp", "_scanner._tcp", "_rdlink._tcp", "_meshcop._udp", "_homekit._tcp",
}

var skipTXT = map[string]bool{"pk": true, "pi": true, "psi": true, "gid": true, "deviceid": true, "id": true,
	"bs": true, "rpba": true, "rpad": true, "rpfl": true, "rphn": true, "rpvr": true, "rpmac": true, "ci": true}

type MDNSService struct {
	Type string            `json:"type"`
	Port int               `json:"port,omitempty"`
	TXT  map[string]string `json:"txt,omitempty"`
}

type MDNSRecord struct {
	Host       string                 `json:"host,omitempty"`
	Services   map[string]MDNSService `json:"services"`
	DeviceInfo map[string]string      `json:"device_info,omitempty"`
}

// MDNS browses Bonjour services with legacy-unicast queries (no need to bind :5353).
type MDNS struct {
	mu   sync.Mutex
	byIP map[string]*MDNSRecord
}

func NewMDNS() *MDNS { return &MDNS{byIP: map[string]*MDNSRecord{}} }

func (m *MDNS) For(ip string) *MDNSRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.byIP[ip]
	if r == nil {
		return nil
	}
	cp := *r
	cp.Services = map[string]MDNSService{}
	for k, v := range r.Services {
		cp.Services[k] = v
	}
	return &cp
}

func (m *MDNS) Run() {
	for {
		m.Browse(3 * time.Second)
		time.Sleep(5 * time.Minute)
	}
}

func query(names []string, qtype uint16, wait time.Duration) []rr {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return nil
	}
	defer c.Close()
	dst := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	for i := 0; i < len(names); i += 12 {
		j := min(i+12, len(names))
		_, _ = c.WriteToUDP(buildQuery(uint16(i+1), qtype, names[i:j]...), dst)
	}
	var out []rr
	buf := make([]byte, 9000)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		_ = c.SetReadDeadline(deadline)
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			break
		}
		rrs, _ := parseMessage(buf[:n])
		out = append(out, rrs...)
	}
	return out
}

func (m *MDNS) Browse(wait time.Duration) {
	types := map[string]bool{}
	for _, t := range defaultServiceTypes {
		types[t+".local"] = true
	}
	for _, r := range query([]string{"_services._dns-sd._udp.local"}, typePTR, wait) {
		if r.Type == typePTR && strings.HasSuffix(r.Target, ".local") {
			types[strings.ToLower(r.Target)] = true
		}
	}
	var names []string
	for t := range types {
		names = append(names, t)
	}
	rrs := query(names, typePTR, wait)

	// follow-up: ask for SRV/TXT of instances whose details weren't included as additionals
	inst := map[string]string{} // instance fqdn -> service type
	for _, r := range rrs {
		if r.Type == typePTR && types[r.Name] {
			inst[r.Target] = r.Name
		}
	}
	var missing []string
	have := map[string]bool{}
	for _, r := range rrs {
		if r.Type == typeSRV {
			have[r.Name] = true
		}
	}
	for n := range inst {
		if !have[n] {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		rrs = append(rrs, query(missing, typeSRV, wait)...)
		rrs = append(rrs, query(missing, typeTXT, wait)...)
	}
	m.ingest(rrs, inst)
}

func (m *MDNS) ingest(rrs []rr, inst map[string]string) {
	srv := map[string]rr{}
	txt := map[string]map[string]string{}
	addr := map[string]string{} // host -> ip
	for _, r := range rrs {
		switch r.Type {
		case typeSRV:
			srv[r.Name] = r
		case typeTXT:
			txt[r.Name] = r.TXT
		case typeA:
			addr[r.Name] = r.IP
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	devInfo := map[string]map[string]string{} // instance label -> txt
	for name, t := range txt {
		if strings.Contains(name, "._device-info._tcp.") {
			devInfo[strings.SplitN(name, "._device-info", 2)[0]] = trimTXT(t)
		}
	}
	for name, stype := range inst {
		s, ok := srv[name]
		if !ok {
			continue
		}
		ip := addr[s.Target]
		if ip == "" {
			continue
		}
		rec := m.byIP[ip]
		if rec == nil {
			rec = &MDNSRecord{Services: map[string]MDNSService{}}
			m.byIP[ip] = rec
		}
		rec.Host = strings.TrimSuffix(s.Target, ".")
		label := s.Orig
		if i := len(label) - len(stype) - 1; i > 0 && strings.EqualFold(label[i:], "."+stype) {
			label = label[:i]
		}
		rec.Services[label+" ["+strings.TrimSuffix(stype, ".local")+"]"] = MDNSService{
			Type: strings.TrimSuffix(stype, ".local"), Port: int(s.Port), TXT: trimTXT(txt[name])}
		if di, ok := devInfo[strings.ToLower(label)]; ok {
			rec.DeviceInfo = di
		}
	}
}

func trimTXT(t map[string]string) map[string]string {
	if len(t) == 0 {
		return nil
	}
	out := map[string]string{}
	for k, v := range t {
		if skipTXT[strings.ToLower(k)] || len(out) >= 25 {
			continue
		}
		if len(v) > 160 {
			v = v[:160]
		}
		out[k] = v
	}
	return out
}
