// Package env reads LANLens settings from environment variables (Docker-friendly).
package env

import (
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mstras/lanlens/internal/ai"
	"github.com/mstras/lanlens/internal/core"
	"github.com/mstras/lanlens/internal/fp"
	"github.com/mstras/lanlens/internal/scan"
)

func Str(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}

func Int(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func Float(k string, def float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(k), 64); err == nil {
		return v
	}
	return def
}

func Bool(k string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func List(k string) []string {
	var out []string
	for _, s := range strings.Split(os.Getenv(k), ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func Engine() core.Config {
	return core.Config{
		OfflineAfter:    Int("OFFLINE_AFTER", 3),
		PersonAwayAfter: Float("PERSON_AWAY_AFTER", 900),
		RetentionDays:   Int("EVENT_RETENTION_DAYS", 90),
		AI: ai.Config{Provider: strings.ToLower(Str("AI_PROVIDER", "")), APIKey: Str("AI_API_KEY", ""),
			Model: Str("AI_MODEL", ""), BaseURL: Str("AI_BASE_URL", "")},
		AIAuto:         Bool("AI_AUTO_IDENTIFY", true),
		AIAutoPortscan: Bool("AI_AUTO_PORTSCAN", true),
		AIAutoDelay:    Float("AI_AUTO_DELAY", 600),
		AIPerCycle:     Int("AI_AUTO_PER_CYCLE", 3),
		AIMinConf:      Float("AI_MIN_CONFIDENCE", 0.5),
		Alerts:         List("ALERT_URLS"),
		AlertNew:       Bool("ALERT_ON_NEW", true),
		AlertWatched:   Bool("ALERT_ON_WATCHED", true),
		AlertIPChange:  Bool("ALERT_ON_IP_CHANGE", false),
		AlertPerson:    Bool("ALERT_ON_PERSON", true),
		SecurityEvery:  time.Duration(Float("SECURITY_CHECK_HOURS", 24) * float64(time.Hour)),
		Webhooks:       List("WEBHOOK_URLS"),
	}
}

func Scanner() *scan.Scanner {
	return &scan.Scanner{Subnets: List("SCAN_SUBNETS"), Retries: Int("ARP_RETRIES", 2),
		Timeout: time.Duration(Float("ARP_TIMEOUT", 2) * float64(time.Second)), DNSServer: Str("DNS_SERVER", "")}
}

func Interval() time.Duration { return time.Duration(Int("SCAN_INTERVAL", 120)) * time.Second }

// NetMonitor returns the internet-health monitor, or nil when NET_MONITOR=false.
func NetMonitor() *fp.NetMonitor {
	if !Bool("NET_MONITOR", true) {
		return nil
	}
	return &fp.NetMonitor{
		Interval:   time.Duration(Int("NET_CHECK_INTERVAL", 60)) * time.Second,
		SpeedEvery: time.Duration(Float("SPEEDTEST_INTERVAL_HOURS", 6) * float64(time.Hour)),
		SpeedURL:   Str("SPEEDTEST_URL", ""),
	}
}
