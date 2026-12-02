package fp

import (
	"crypto/tls"
	"fmt"
	"github.com/mstras/lanlens/internal/sysexec"
	"io"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mstras/lanlens/internal/model"
)

// CommonPorts covers home/IoT/server services; a deep scan adds 1-1024.
var CommonPorts = []int{21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 515, 548,
	554, 587, 631, 853, 993, 995, 1080, 1400, 1433, 1883, 1925, 1926, 1935, 2049, 2375, 2376, 3000, 3001, 3306,
	3389, 3689, 4070, 5000, 5001, 5060, 5357, 5432, 5555, 5900, 6053, 6379, 6443, 6466, 6467, 7000, 7100,
	7547, 8000, 8001, 8006, 8008, 8009, 8060, 8080, 8081, 8088, 8096, 8123, 8200, 8443, 8444, 8554, 8880,
	8883, 8888, 8889, 9000, 9080, 9090, 9100, 9443, 9999, 10000, 10001, 32400, 32469, 49152, 49153, 55443, 62078}

var serviceNames = map[int]string{21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 81: "http",
	88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap", 389: "ldap", 443: "https",
	445: "smb", 465: "smtps", 515: "lpd", 548: "afp", 554: "rtsp", 587: "submission", 631: "ipp", 853: "dns-tls",
	993: "imaps", 995: "pop3s", 1400: "sonos", 1433: "mssql", 1883: "mqtt", 1925: "philips-tv", 1926: "philips-tv",
	1935: "rtmp", 2049: "nfs", 2375: "docker", 2376: "docker-tls", 3000: "http-alt", 3306: "mysql", 3389: "rdp",
	3689: "daap", 4070: "spotify-connect", 5000: "upnp/synology", 5001: "synology-https", 5060: "sip",
	5357: "wsd", 5432: "postgres", 5555: "adb", 5900: "vnc", 6053: "esphome", 6379: "redis", 6443: "kubernetes",
	6466: "androidtv-remote", 6467: "androidtv-pair", 7000: "airplay", 7100: "airplay", 7547: "tr-069",
	8000: "http-alt", 8006: "proxmox", 8008: "chromecast", 8009: "chromecast", 8060: "roku-ecp", 8080: "http-proxy",
	8096: "jellyfin", 8123: "home-assistant", 8443: "https-alt", 8554: "rtsp-alt", 8883: "mqtt-tls",
	9000: "http-alt", 9100: "jetdirect", 9443: "https-alt", 32400: "plex", 49152: "upnp", 62078: "iphone-sync"}

var webPorts = []int{80, 443, 8080, 8443, 8000, 8008, 8081, 5000, 5001, 8006, 9000, 32400, 1400, 49152, 7000, 8123, 8096, 8060}

func isTLSPort(p int) bool {
	return p == 443 || p == 8443 || p == 5001 || p == 8006 || p == 9443 || p == 6443
}

// PortScan does a concurrent TCP connect scan with light banner grabbing.
func PortScan(ip string, deep bool, top int) model.PortScanResult {
	ports := append([]int(nil), CommonPorts...)
	if deep {
		seen := map[int]bool{}
		for _, p := range ports {
			seen[p] = true
		}
		for p := 1; p <= 1024; p++ {
			if !seen[p] {
				ports = append(ports, p)
			}
		}
	} else if top > 0 && top < len(ports) {
		ports = ports[:top]
	}
	var mu sync.Mutex
	var open []model.Port
	var wg sync.WaitGroup
	sem := make(chan struct{}, 200)
	for _, p := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			c, err := net.DialTimeout("tcp4", net.JoinHostPort(ip, strconv.Itoa(p)), 800*time.Millisecond)
			if err != nil {
				return
			}
			port := model.Port{Port: p, Proto: "tcp", Service: serviceNames[p]}
			port.Product = banner(c, p)
			c.Close()
			mu.Lock()
			open = append(open, port)
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })
	res := model.PortScanResult{Ports: open}
	var ps []int
	for _, p := range open {
		ps = append(ps, p.Port)
	}
	res.HTTP = HTTPProbe(ip, ps)
	for _, h := range res.HTTP {
		if s, ok := h["server"].(string); ok {
			for i := range res.Ports {
				if res.Ports[i].Port == h["port"].(int) && res.Ports[i].Product == "" {
					res.Ports[i].Product = s
				}
			}
		}
	}
	return res
}

var printable = regexp.MustCompile(`[^\x20-\x7e]+`)

func banner(c net.Conn, port int) string {
	for _, wp := range webPorts {
		if wp == port {
			return ""
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
	buf := make([]byte, 160)
	n, _ := c.Read(buf)
	if n <= 0 {
		return ""
	}
	s := strings.TrimSpace(printable.ReplaceAllString(string(buf[:n]), " "))
	if len(s) > 100 {
		s = s[:100]
	}
	return s
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// HTTPProbe records Server headers, page titles and auth realms on web ports.
func HTTPProbe(ip string, open []int) []map[string]any {
	set := map[int]bool{}
	for _, p := range open {
		set[p] = true
	}
	cl := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // fingerprinting LAN devices with self-signed certs
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var out []map[string]any
	for _, p := range webPorts {
		if !set[p] || len(out) >= 4 {
			continue
		}
		scheme := "http"
		if isTLSPort(p) {
			scheme = "https"
		}
		item := map[string]any{"port": p}
		req, _ := http.NewRequest("GET", fmt.Sprintf("%s://%s:%d/", scheme, ip, p), nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 LANLens")
		resp, err := cl.Do(req)
		if err != nil {
			item["error"] = "unreachable"
			out = append(out, item)
			continue
		}
		item["status"] = resp.StatusCode
		for _, h := range []string{"Server", "X-Powered-By", "WWW-Authenticate"} {
			if v := resp.Header.Get(h); v != "" {
				if len(v) > 120 {
					v = v[:120]
				}
				item[strings.ToLower(h)] = v
			}
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if m := titleRe.FindSubmatch(body); m != nil {
			t := strings.Join(strings.Fields(string(m[1])), " ")
			if len(t) > 120 {
				t = t[:120]
			}
			item["title"] = t
		}
		out = append(out, item)
	}
	return out
}

var (
	lossRe = regexp.MustCompile(`([\d.]+)% (?:packet )?loss`)
	unixRe = regexp.MustCompile(`= ([\d.]+)/([\d.]+)/([\d.]+)`)
	winRe  = regexp.MustCompile(`Minimum = (\d+)ms, Maximum = (\d+)ms, Average = (\d+)ms`)
)

// Ping uses the system ping (no privileges needed); falls back to TCP connect timing.
func Ping(ip string) model.PingResult {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = sysexec.Command("ping", "-n", "4", "-w", "1000", ip)
	} else {
		cmd = sysexec.Command("ping", "-c", "4", "-W", "1", ip)
		if runtime.GOOS == "darwin" {
			cmd = sysexec.Command("/sbin/ping", "-c", "4", "-W", "1000", ip)
		}
	}
	out, err := cmd.CombinedOutput()
	s := string(out)
	res := model.PingResult{Method: "icmp", Loss: 100}
	if m := lossRe.FindStringSubmatch(s); m != nil {
		res.Loss, _ = strconv.ParseFloat(m[1], 64)
	}
	f := func(x string) *float64 { v, _ := strconv.ParseFloat(x, 64); return &v }
	if m := unixRe.FindStringSubmatch(s); m != nil {
		res.Min, res.Avg, res.Max = f(m[1]), f(m[2]), f(m[3])
	} else if m := winRe.FindStringSubmatch(s); m != nil {
		res.Min, res.Max, res.Avg = f(m[1]), f(m[2]), f(m[3])
	}
	res.Reachable = err == nil && res.Avg != nil
	if !res.Reachable {
		// many devices drop ICMP but answer (or refuse) TCP; a RST still proves they're there
		for _, p := range []int{80, 443, 22, 62078, 8080, 7000} {
			t0 := time.Now()
			c, err := net.DialTimeout("tcp4", net.JoinHostPort(ip, strconv.Itoa(p)), time.Second)
			if err == nil || strings.Contains(fmt.Sprint(err), "refused") {
				if c != nil {
					c.Close()
				}
				ms := float64(time.Since(t0).Microseconds()) / 1000
				return model.PingResult{Reachable: true, Loss: 0, Min: &ms, Avg: &ms, Max: &ms, Method: fmt.Sprintf("tcp/%d", p)}
			}
		}
	}
	return res
}

// Wake sends a Wake-on-LAN magic packet to the given broadcast addresses.
func Wake(mac string, broadcasts []string) ([]string, error) {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return nil, err
	}
	pkt := make([]byte, 0, 102)
	for i := 0; i < 6; i++ {
		pkt = append(pkt, 0xff)
	}
	for i := 0; i < 16; i++ {
		pkt = append(pkt, hw...)
	}
	targets := append([]string{"255.255.255.255"}, broadcasts...)
	for _, t := range targets {
		for _, port := range []string{"9", "7"} {
			if c, err := net.Dial("udp4", net.JoinHostPort(t, port)); err == nil {
				_, _ = c.Write(pkt)
				c.Close()
			}
		}
	}
	return targets, nil
}
