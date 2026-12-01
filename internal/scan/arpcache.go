package scan

import (
	"net"
	"sync"
	"time"
)

// poke sends a tiny UDP datagram to every host so the OS resolves (ARPs) each address,
// which populates the neighbour cache without needing raw-socket privileges.
func poke(hosts []net.IP) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 128)
	for _, ip := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(ip net.IP) {
			defer wg.Done()
			defer func() { <-sem }()
			c, err := net.DialTimeout("udp4", net.JoinHostPort(ip.String(), "9"), 200*time.Millisecond)
			if err == nil {
				_, _ = c.Write([]byte{0})
				c.Close()
			}
		}(ip)
	}
	wg.Wait()
}

// cacheSweep is the unprivileged discovery path: poke, wait, then read the OS ARP table.
func cacheSweep(it Iface, timeout time.Duration) (map[string]string, error) {
	hosts := Hosts(it.Net)
	poke(hosts)
	time.Sleep(timeout)
	poke(hosts) // second round catches slow responders
	time.Sleep(timeout / 2)
	table, err := readARPTable()
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for ip, mac := range table {
		if p := net.ParseIP(ip); p != nil && it.Net.Contains(p) {
			out[mac] = ip
		}
	}
	return out, nil
}
