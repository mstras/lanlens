// Package fp gathers fingerprint evidence (mDNS, SSDP, HTTP, ports) and runs network tools.
package fp

import (
	"encoding/binary"
	"errors"
	"strings"
)

// Minimal DNS wire-format encoder/decoder, enough for mDNS service discovery.

const (
	typeA   = 1
	typePTR = 12
	typeTXT = 16
	typeSRV = 33
)

type rr struct {
	Orig   string
	Name   string
	Type   uint16
	Target string            // PTR / SRV target
	Port   uint16            // SRV
	TXT    map[string]string // TXT
	IP     string            // A
}

func encodeName(b []byte, name string) []byte {
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l == "" {
			continue
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func buildQuery(id uint16, qtype uint16, names ...string) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[4:], uint16(len(names)))
	for _, n := range names {
		b = encodeName(b, n)
		b = binary.BigEndian.AppendUint16(b, qtype)
		b = binary.BigEndian.AppendUint16(b, 0x8001) // QU bit + class IN
	}
	return b
}

var errShort = errors.New("short dns message")

func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	jumped, end := false, 0
	for hops := 0; hops < 64; hops++ {
		if off >= len(msg) {
			return "", 0, errShort
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if !jumped {
				end = off + 1
			}
			return strings.Join(labels, "."), end, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errShort
			}
			if !jumped {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			jumped = true
		default:
			if off+1+l > len(msg) {
				return "", 0, errShort
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return "", 0, errors.New("dns name loop")
}

func parseMessage(msg []byte) ([]rr, error) {
	if len(msg) < 12 {
		return nil, errShort
	}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	total := int(binary.BigEndian.Uint16(msg[6:])) + int(binary.BigEndian.Uint16(msg[8:])) + int(binary.BigEndian.Uint16(msg[10:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := readName(msg, off)
		if err != nil {
			return nil, err
		}
		off = n + 4
	}
	var out []rr
	for i := 0; i < total; i++ {
		name, n, err := readName(msg, off)
		if err != nil || n+10 > len(msg) {
			return out, err
		}
		typ := binary.BigEndian.Uint16(msg[n:])
		rdlen := int(binary.BigEndian.Uint16(msg[n+8:]))
		rd := n + 10
		if rd+rdlen > len(msg) {
			return out, errShort
		}
		r := rr{Orig: name, Name: strings.ToLower(name), Type: typ}
		switch typ {
		case typeA:
			if rdlen == 4 {
				r.IP = ipString(msg[rd : rd+4])
			}
		case typePTR:
			r.Target, _, _ = readName(msg, rd)
		case typeSRV:
			if rdlen > 6 {
				r.Port = binary.BigEndian.Uint16(msg[rd+4:])
				r.Target, _, _ = readName(msg, rd+6)
			}
		case typeTXT:
			r.TXT = map[string]string{}
			p := rd
			for p < rd+rdlen {
				l := int(msg[p])
				if p+1+l > rd+rdlen {
					break
				}
				k, v, _ := strings.Cut(string(msg[p+1:p+1+l]), "=")
				if k != "" {
					r.TXT[k] = v
				}
				p += 1 + l
			}
		}
		out = append(out, r)
		off = rd + rdlen
	}
	return out, nil
}

func ipString(b []byte) string {
	return strings.Join([]string{itoa(b[0]), itoa(b[1]), itoa(b[2]), itoa(b[3])}, ".")
}

func itoa(v byte) string {
	if v == 0 {
		return "0"
	}
	var s []byte
	for v > 0 {
		s = append([]byte{'0' + v%10}, s...)
		v /= 10
	}
	return string(s)
}
