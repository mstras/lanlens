package scan

import (
	"github.com/mstras/lanlens/internal/sysexec"
	"strings"
)

func DefaultGateway() string {
	out, err := sysexec.Command("/sbin/route", "-n", "get", "default").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && k == "gateway" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
