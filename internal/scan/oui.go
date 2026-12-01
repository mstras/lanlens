package scan

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strconv"
	"strings"
	"sync"
)

//go:embed oui.txt.gz
var ouiGz []byte

var (
	ouiOnce sync.Once
	ouiMap  map[string]string
)

func loadOUI() {
	ouiMap = make(map[string]string, 40000)
	zr, err := gzip.NewReader(bytes.NewReader(ouiGz))
	if err != nil {
		return
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "\t"); ok {
			ouiMap[k] = v
		}
	}
}

// Vendor returns the IEEE-registered organisation for a MAC address.
func Vendor(mac string) string {
	ouiOnce.Do(loadOUI)
	h := strings.ToUpper(strings.NewReplacer(":", "", "-", "").Replace(mac))
	if len(h) < 6 {
		return ""
	}
	return ouiMap[h[:6]]
}

// Randomized reports whether the locally-administered bit is set (private / rotating MACs).
func Randomized(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	b, err := strconv.ParseUint(mac[:2], 16, 8)
	return err == nil && b&0x02 != 0
}

// NormMAC lower-cases and zero-pads a MAC ("0:1b:21:a:b:c" -> "00:1b:21:0a:0b:0c").
func NormMAC(s string) string {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", ":"))
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return ""
	}
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		} else if len(p) != 2 {
			return ""
		}
	}
	out := strings.Join(parts, ":")
	if out == "00:00:00:00:00:00" || out == "ff:ff:ff:ff:ff:ff" {
		return ""
	}
	return out
}
