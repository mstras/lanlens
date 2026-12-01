package fp

import (
	"encoding/binary"
	"testing"
)

func appendRR(b []byte, name string, typ uint16, rdata []byte) []byte {
	b = encodeName(b, name)
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint32(b, 120)
	b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
	return append(b, rdata...)
}

func TestParseAndIngest(t *testing.T) {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[6:], 5)
	inst := "Living Room._googlecast._tcp.local"
	msg = appendRR(msg, "_googlecast._tcp.local", typePTR, encodeName(nil, inst))
	srv := []byte{0, 0, 0, 0, 0x1f, 0x49}
	msg = appendRR(msg, inst, typeSRV, encodeName(srv, "abc123.local"))
	txt := []byte{}
	for _, s := range []string{"md=Chromecast Ultra", "fn=Living Room", "id=secret"} {
		txt = append(txt, byte(len(s)))
		txt = append(txt, s...)
	}
	msg = appendRR(msg, inst, typeTXT, txt)
	msg = appendRR(msg, "abc123.local", typeA, []byte{192, 168, 50, 77})
	msg = appendRR(msg, "Living Room._device-info._tcp.local", typeTXT, append([]byte{byte(len("model=AudioAccessory5,1"))}, "model=AudioAccessory5,1"...))
	rrs, err := parseMessage(msg)
	if err != nil || len(rrs) != 5 {
		t.Fatalf("parse: %v %d", err, len(rrs))
	}
	m := NewMDNS()
	m.ingest(rrs, map[string]string{"living room._googlecast._tcp.local": "_googlecast._tcp.local"})
	r := m.For("192.168.1.77")
	if r == nil {
		t.Fatal("no record")
	}
	s := r.Services["Living Room [_googlecast._tcp]"]
	if s.Port != 8009 || s.TXT["md"] != "Chromecast Ultra" || s.TXT["id"] != "" {
		t.Fatalf("bad service %+v", r)
	}
	if r.DeviceInfo["model"] != "AudioAccessory5,1" || r.Host != "abc123.local" {
		t.Fatalf("bad host/devinfo %+v", r)
	}
}
