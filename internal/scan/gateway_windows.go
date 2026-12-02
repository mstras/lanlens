package scan

import (
	"github.com/mstras/lanlens/internal/sysexec"
	"net"
	"strings"
)

func DefaultGateway() string {
	cmd := sysexec.Command("route", "print", "-4", "0.0.0.0")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" && net.ParseIP(f[2]) != nil {
			return f[2]
		}
	}
	return ""
}
