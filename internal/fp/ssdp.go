package fp

import (
	"bufio"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

type UPnPDevice struct {
	FriendlyName     string       `xml:"friendlyName" json:"friendlyName,omitempty"`
	Manufacturer     string       `xml:"manufacturer" json:"manufacturer,omitempty"`
	ModelName        string       `xml:"modelName" json:"modelName,omitempty"`
	ModelNumber      string       `xml:"modelNumber" json:"modelNumber,omitempty"`
	ModelDescription string       `xml:"modelDescription" json:"modelDescription,omitempty"`
	DeviceType       string       `xml:"deviceType" json:"deviceType,omitempty"`
	Children         []UPnPDevice `xml:"deviceList>device" json:"-"`
}

type SSDPRecord struct {
	Server  string       `json:"server,omitempty"`
	ST      []string     `json:"st,omitempty"`
	Devices []UPnPDevice `json:"devices,omitempty"`
}

type SSDP struct {
	mu    sync.Mutex
	byIP  map[string]*SSDPRecord
	cache map[string][]UPnPDevice
}

func NewSSDP() *SSDP { return &SSDP{byIP: map[string]*SSDPRecord{}, cache: map[string][]UPnPDevice{}} }

func (s *SSDP) For(ip string) *SSDPRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.byIP[ip]; r != nil {
		cp := *r
		return &cp
	}
	return nil
}

func (s *SSDP) Run() {
	for {
		s.Probe(4 * time.Second)
		time.Sleep(10 * time.Minute)
	}
}

func (s *SSDP) Probe(wait time.Duration) int {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return 0
	}
	defer c.Close()
	msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n"
	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	for i := 0; i < 2; i++ {
		_, _ = c.WriteToUDP([]byte(msg), dst)
	}
	type acc struct {
		server  string
		st, loc map[string]bool
	}
	seen := map[string]*acc{}
	buf := make([]byte, 8192)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		_ = c.SetReadDeadline(deadline)
		n, from, err := c.ReadFromUDP(buf)
		if err != nil {
			break
		}
		ip := from.IP.String()
		a := seen[ip]
		if a == nil {
			a = &acc{st: map[string]bool{}, loc: map[string]bool{}}
			seen[ip] = a
		}
		sc := bufio.NewScanner(strings.NewReader(string(buf[:n])))
		for sc.Scan() {
			k, v, ok := strings.Cut(sc.Text(), ":")
			if !ok {
				continue
			}
			v = strings.TrimSpace(v)
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "server":
				a.server = v
			case "st":
				if len(a.st) < 12 {
					a.st[v] = true
				}
			case "location":
				if strings.HasPrefix(v, "http") {
					a.loc[v] = true
				}
			}
		}
	}
	for ip, a := range seen {
		rec := &SSDPRecord{Server: a.server}
		for st := range a.st {
			rec.ST = append(rec.ST, st)
		}
		sort.Strings(rec.ST)
		n := 0
		for loc := range a.loc {
			if n++; n > 3 {
				break
			}
			for _, d := range s.describe(loc) {
				if len(rec.Devices) < 4 {
					rec.Devices = append(rec.Devices, d)
				}
			}
		}
		s.mu.Lock()
		s.byIP[ip] = rec
		s.mu.Unlock()
	}
	return len(seen)
}

func (s *SSDP) describe(url string) []UPnPDevice {
	s.mu.Lock()
	if d, ok := s.cache[url]; ok {
		s.mu.Unlock()
		return d
	}
	s.mu.Unlock()
	var out []UPnPDevice
	cl := http.Client{Timeout: 3 * time.Second}
	if resp, err := cl.Get(url); err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		resp.Body.Close()
		var root struct {
			Device UPnPDevice `xml:"device"`
		}
		if xml.Unmarshal(body, &root) == nil {
			var walk func(d UPnPDevice)
			walk = func(d UPnPDevice) {
				if d.Manufacturer != "" || d.ModelName != "" || d.FriendlyName != "" {
					out = append(out, d)
				}
				for _, c := range d.Children {
					walk(c)
				}
			}
			walk(root.Device)
		}
	}
	s.mu.Lock()
	s.cache[url] = out
	s.mu.Unlock()
	return out
}
