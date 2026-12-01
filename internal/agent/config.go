// Package agent runs LANLens on a desktop or server: it scans the local network, keeps a local
// copy of its site, and (when linked) streams sweeps to the hub and tunnels the app's API there
// so every agent can see and control every site.
package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
)

type Config struct {
	HubURL   string `json:"hub_url,omitempty"`
	Key      string `json:"key,omitempty"`
	SiteID   string `json:"site_id"`
	SiteName string `json:"site_name,omitempty"`
}

func (c Config) Linked() bool { return c.HubURL != "" && c.Key != "" }

// SystemDir is used when running as a background service (root / SYSTEM).
func SystemDir() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/LANLens"
	case "windows":
		if p := os.Getenv("ProgramData"); p != "" {
			return filepath.Join(p, "LANLens")
		}
		return `C:\ProgramData\LANLens`
	default:
		return "/var/lib/lanlens"
	}
}

// UserDir is used by the desktop app when no background service is installed.
func UserDir() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = "."
	}
	return filepath.Join(d, "LANLens")
}

func DefaultDir() string {
	if isPrivileged() {
		return SystemDir()
	}
	return UserDir()
}

func LoadConfig(dir string) (Config, error) {
	var c Config
	b, err := os.ReadFile(filepath.Join(dir, "agent.json"))
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(b, &c)
}

func SaveConfig(dir string, c Config) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(filepath.Join(dir, "agent.json"), b, 0o600)
}
