package scan

import (
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"strings"
)

func DefaultGateway() string {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 4 || f[1] != "00000000" {
			continue
		}
		flags, _ := strconv.ParseUint(f[3], 16, 32)
		gw, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil || flags&2 == 0 {
			continue
		}
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, uint32(gw))
		return ip.String()
	}
	return ""
}
