package fp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOutageNeedsTwoFailuresAndIsReported(t *testing.T) {
	up := true
	n := &NetMonitor{Probe: func() (bool, float64) { return up, 12 }}
	n.Check()
	st, _, _ := n.Drain()
	if st == nil || !st.Up || *st.LatencyMs != 12 {
		t.Fatalf("want up, got %+v", st)
	}
	up = false
	n.Check() // one blip is not an outage
	if st, _, _ := n.Drain(); !st.Up {
		t.Fatal("single failure must not count as down")
	}
	n.Check()
	st, outs, _ := n.Drain()
	if st.Up || len(outs) != 0 {
		t.Fatalf("want down with no finished outage yet, got %+v %v", st, outs)
	}
	up = true
	n.Check()
	st, outs, _ = n.Drain()
	if !st.Up || len(outs) != 1 || outs[0].End < outs[0].Start {
		t.Fatalf("want one finished outage, got %+v %v", st, outs)
	}
}

func TestUPnPPortMappings(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/desc.xml" {
			io.WriteString(w, `<root><device><serviceList><service>
			<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
			<controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		switch {
		case strings.Contains(body, "GetExternalIPAddress"):
			io.WriteString(w, `<s:Envelope><s:Body><u:R><NewExternalIPAddress>203.0.113.9</NewExternalIPAddress></u:R></s:Body></s:Envelope>`)
		case strings.Contains(body, "<NewPortMappingIndex>0<"):
			io.WriteString(w, `<s:Envelope><s:Body><u:R><NewRemoteHost></NewRemoteHost><NewExternalPort>32400</NewExternalPort>
			<NewProtocol>TCP</NewProtocol><NewInternalPort>32400</NewInternalPort><NewInternalClient>192.168.1.10</NewInternalClient>
			<NewEnabled>1</NewEnabled><NewPortMappingDescription>Plex Media Server</NewPortMappingDescription></u:R></s:Body></s:Envelope>`)
		default:
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	g := igdFromDescription(srv.Client(), srv.URL+"/desc.xml")
	if g == nil {
		t.Fatal("IGD control URL not found")
	}
	if ip := g.externalIP(); ip != "203.0.113.9" {
		t.Fatalf("external ip %q", ip)
	}
	m := g.mappings(10)
	if len(m) != 1 || m[0].ExternalPort != 32400 || m[0].InternalIP != "192.168.1.10" || m[0].Description != "Plex Media Server" || !m[0].Enabled {
		t.Fatalf("mappings %+v", m)
	}
}
