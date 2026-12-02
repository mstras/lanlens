package fp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mstras/lanlens/internal/model"
)

// SecurityScan checks the local network's router: port forwards opened via UPnP, and DNS tampering.
func SecurityScan() model.SecurityReport {
	r := model.SecurityReport{TS: model.Now()}
	ctl, err := findIGD(4 * time.Second)
	if err != nil {
		r.UPnPError = err.Error()
	} else if ctl != nil {
		r.UPnP = true
		r.ExternalIP = ctl.externalIP()
		r.Mappings = ctl.mappings(128)
	}
	r.DNSHijack, r.NXRedirect, r.DNSDetail = checkDNS()
	return r
}

type igdControl struct {
	url, service string
	cl           *http.Client
}

var serviceRe = regexp.MustCompile(`(?s)<service>.*?</service>`)
var tagRe = func(tag string) *regexp.Regexp {
	return regexp.MustCompile(`<` + tag + `>\s*([^<]*?)\s*</` + tag + `>`)
}

func findIGD(wait time.Duration) (*igdControl, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	for _, st := range []string{"urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"} {
		msg := fmt.Sprintf("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: %s\r\n\r\n", st)
		_, _ = c.WriteToUDP([]byte(msg), dst)
	}
	locs := map[string]bool{}
	buf := make([]byte, 4096)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		_ = c.SetReadDeadline(deadline)
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			break
		}
		for _, line := range strings.Split(string(buf[:n]), "\r\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "location") {
				locs[strings.TrimSpace(v)] = true
			}
		}
	}
	cl := &http.Client{Timeout: 5 * time.Second}
	for loc := range locs {
		if ctl := igdFromDescription(cl, loc); ctl != nil {
			return ctl, nil
		}
	}
	return nil, nil // no IGD answered: UPnP is off (good)
}

func igdFromDescription(cl *http.Client, loc string) *igdControl {
	resp, err := cl.Get(loc)
	if err != nil {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	resp.Body.Close()
	base, _ := url.Parse(loc)
	if m := tagRe("URLBase").FindSubmatch(body); m != nil {
		if u, err := url.Parse(string(m[1])); err == nil && u.Host != "" {
			base = u
		}
	}
	for _, svc := range serviceRe.FindAll(body, -1) {
		st := tagRe("serviceType").FindSubmatch(svc)
		cu := tagRe("controlURL").FindSubmatch(svc)
		if st == nil || cu == nil {
			continue
		}
		t := string(st[1])
		if strings.Contains(t, "WANIPConnection") || strings.Contains(t, "WANPPPConnection") {
			u, err := base.Parse(string(cu[1]))
			if err != nil {
				continue
			}
			return &igdControl{url: u.String(), service: t, cl: cl}
		}
	}
	return nil
}

func (g *igdControl) soap(action string, args map[string]string) (map[string]string, error) {
	var b strings.Builder
	for k, v := range args {
		fmt.Fprintf(&b, "<%s>%s</%s>", k, v, k)
	}
	env := fmt.Sprintf(`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>`,
		action, g.service, b.String(), action)
	req, _ := http.NewRequest("POST", g.url, bytes.NewBufferString(env))
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", fmt.Sprintf(`"%s#%s"`, g.service, action))
	resp, err := g.cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	out := map[string]string{}
	dec := xml.NewDecoder(bytes.NewReader(body))
	var cur string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			cur = t.Name.Local
		case xml.CharData:
			if cur != "" && strings.HasPrefix(cur, "New") {
				out[cur] = strings.TrimSpace(string(t))
			}
		case xml.EndElement:
			cur = ""
		}
	}
	return out, nil
}

func (g *igdControl) externalIP() string {
	r, err := g.soap("GetExternalIPAddress", nil)
	if err != nil {
		return ""
	}
	return r["NewExternalIPAddress"]
}

func (g *igdControl) mappings(max int) []model.PortMapping {
	var out []model.PortMapping
	for i := 0; i < max; i++ {
		r, err := g.soap("GetGenericPortMappingEntry", map[string]string{"NewPortMappingIndex": strconv.Itoa(i)})
		if err != nil {
			break // SOAP fault 713 = index out of range
		}
		ext, _ := strconv.Atoi(r["NewExternalPort"])
		in, _ := strconv.Atoi(r["NewInternalPort"])
		out = append(out, model.PortMapping{ExternalPort: ext, Protocol: r["NewProtocol"], InternalIP: r["NewInternalClient"],
			InternalPort: in, Description: r["NewPortMappingDescription"], Enabled: r["NewEnabled"] != "0", RemoteHost: r["NewRemoteHost"]})
	}
	return out
}

// checkDNS compares well-known names against their fixed addresses, and checks whether
// nonexistent names resolve (ISP "search" redirection).
func checkDNS() (hijack, nxRedirect bool, detail string) {
	res := &net.Resolver{}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	known := map[string][]string{
		"one.one.one.one": {"1.1.1.1", "1.0.0.1"},
		"dns.google":      {"8.8.8.8", "8.8.4.4"},
	}
	var notes []string
	resolved := 0
	for name, want := range known {
		ips, err := res.LookupHost(ctx, name)
		if err != nil {
			continue
		}
		resolved++
		match := false
		for _, ip := range ips {
			for _, w := range want {
				if ip == w {
					match = true
				}
			}
		}
		if !match {
			hijack = true
			notes = append(notes, fmt.Sprintf("%s resolved to %s (expected %s)", name, strings.Join(ips, ", "), strings.Join(want, " or ")))
		}
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	nx := "lanlens-check-" + hex.EncodeToString(b) + ".example.com"
	if ips, err := res.LookupHost(ctx, nx); err == nil && len(ips) > 0 {
		nxRedirect = true
		notes = append(notes, "nonexistent domains resolve to "+strings.Join(ips, ", "))
	}
	if resolved == 0 && len(notes) == 0 {
		notes = append(notes, "DNS check skipped (no internet)")
	}
	return hijack, nxRedirect, strings.Join(notes, "; ")
}
