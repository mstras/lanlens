package scan

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mstras/lanlens/internal/model"
)

type Scanner struct {
	Subnets   []string // optional explicit CIDRs
	Timeout   time.Duration
	Retries   int
	DNSServer string // defaults to the gateway

	mu       sync.Mutex
	names    map[string]nameEntry // ip -> cached reverse lookup
	resolver *net.Resolver
}

type nameEntry struct {
	name string
	at   time.Time
}

func (s *Scanner) Targets() []Iface {
	ifs := LocalIfaces()
	if len(s.Subnets) == 0 {
		return ifs
	}
	var out []Iface
	for _, c := range s.Subnets {
		_, n, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil {
			continue
		}
		for _, it := range ifs {
			if n.Contains(it.IP) {
				it.Net = n
				out = append(out, it)
			}
		}
	}
	return out
}

// Sweep discovers hosts on every target network.
func (s *Scanner) Sweep() model.Sweep {
	t0 := time.Now()
	if s.Timeout == 0 {
		s.Timeout = 2 * time.Second
	}
	sw := model.Sweep{TS: model.Now(), Gateway: DefaultGateway()}
	targets := s.Targets()
	if len(targets) == 0 {
		sw.Errors = append(sw.Errors, "no private IPv4 network found (in Docker, use network_mode: host)")
	}
	found := map[string]string{}
	self := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, it := range targets {
		sw.Networks = append(sw.Networks, it.CIDR())
		self[strings.ToLower(it.MAC.String())] = true
		found[strings.ToLower(it.MAC.String())] = it.IP.String()
		wg.Add(1)
		go func(it Iface) {
			defer wg.Done()
			res, limited, err := ArpSweep(it, s.Timeout, s.Retries)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				sw.Errors = append(sw.Errors, fmt.Sprintf("%s: %v", it.CIDR(), err))
			}
			if limited {
				sw.Limited = true
			}
			for mac, ip := range res {
				if m := NormMAC(mac); m != "" {
					found[m] = ip
				}
			}
		}(it)
	}
	wg.Wait()

	hosts := make([]model.Host, 0, len(found))
	var nwg sync.WaitGroup
	var hmu sync.Mutex
	sem := make(chan struct{}, 32)
	for mac, ip := range found {
		nwg.Add(1)
		sem <- struct{}{}
		go func(mac, ip string) {
			defer nwg.Done()
			defer func() { <-sem }()
			h := model.Host{MAC: mac, IP: ip, Self: self[mac]}
			h.Hostname = s.reverse(ip, sw.Gateway)
			if h.Self && h.Hostname == "" {
				h.Hostname, _ = os.Hostname()
			}
			hmu.Lock()
			hosts = append(hosts, h)
			hmu.Unlock()
		}(mac, ip)
	}
	nwg.Wait()
	sw.Hosts = hosts
	sw.Duration = time.Since(t0).Seconds()
	return sw
}

// reverse resolves PTR names via the router (which knows DHCP names), cached for 30 minutes.
func (s *Scanner) reverse(ip, gw string) string {
	s.mu.Lock()
	if s.names == nil {
		s.names = map[string]nameEntry{}
	}
	if e, ok := s.names[ip]; ok && time.Since(e.at) < 30*time.Minute {
		s.mu.Unlock()
		return e.name
	}
	if s.resolver == nil {
		server := s.DNSServer
		if server == "" {
			server = gw
		}
		if server != "" {
			s.resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 1500 * time.Millisecond}
				return d.DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
			}}
		}
	}
	r := s.resolver
	s.mu.Unlock()

	name := ""
	for _, res := range []*net.Resolver{r, net.DefaultResolver} {
		if res == nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		names, err := res.LookupAddr(ctx, ip)
		cancel()
		if err == nil && len(names) > 0 {
			name = strings.TrimSuffix(names[0], ".")
			break
		}
	}
	s.mu.Lock()
	s.names[ip] = nameEntry{name, time.Now()}
	s.mu.Unlock()
	return name
}
