// Package svc installs the agent as a background service so scanning continues when the app is closed:
// a LaunchDaemon on macOS (root → real ARP via BPF), a systemd unit on Linux, a SYSTEM scheduled task on Windows.
package svc

import (
	"fmt"
	"github.com/mstras/lanlens/internal/sysexec"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const label = "com.lanlens.agent"

func run(name string, args ...string) error {
	out, err := sysexec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Install registers `exe agent <args>` to start at boot. It must run with admin rights.
func Install(exe string, args []string) error {
	exe, _ = filepath.Abs(exe)
	switch runtime.GOOS {
	case "darwin":
		plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>%s</string>
  <key>ProgramArguments</key><array><string>%s</string><string>agent</string>%s</array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/Library/Logs/LANLens.log</string>
  <key>StandardOutPath</key><string>/Library/Logs/LANLens.log</string>
</dict></plist>
`, label, exe, xmlArgs(args))
		path := "/Library/LaunchDaemons/" + label + ".plist"
		_ = run("launchctl", "bootout", "system/"+label)
		if err := os.WriteFile(path, []byte(plist), 0o644); err != nil {
			return err
		}
		return run("launchctl", "bootstrap", "system", path)
	case "linux":
		unit := fmt.Sprintf(`[Unit]
Description=LANLens agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s agent %s
Restart=always
RestartSec=5
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
`, exe, strings.Join(args, " "))
		if err := os.WriteFile("/etc/systemd/system/lanlens-agent.service", []byte(unit), 0o644); err != nil {
			return err
		}
		if err := run("systemctl", "daemon-reload"); err != nil {
			return err
		}
		return run("systemctl", "enable", "--now", "lanlens-agent")
	case "windows":
		cmd := fmt.Sprintf(`cmd /c set LANLENS_SERVICE=1 ^&^& "%s" agent %s`, exe, strings.Join(args, " "))
		_ = run("schtasks", "/Delete", "/TN", "LANLens Agent", "/F")
		return run("schtasks", "/Create", "/TN", "LANLens Agent", "/SC", "ONSTART", "/RU", "SYSTEM", "/RL", "HIGHEST", "/TR", cmd, "/F")
	}
	return fmt.Errorf("unsupported OS %s", runtime.GOOS)
}

func Uninstall() error {
	switch runtime.GOOS {
	case "darwin":
		_ = run("launchctl", "bootout", "system/"+label)
		return os.Remove("/Library/LaunchDaemons/" + label + ".plist")
	case "linux":
		_ = run("systemctl", "disable", "--now", "lanlens-agent")
		return os.Remove("/etc/systemd/system/lanlens-agent.service")
	case "windows":
		_ = run("schtasks", "/End", "/TN", "LANLens Agent")
		return run("schtasks", "/Delete", "/TN", "LANLens Agent", "/F")
	}
	return nil
}

var (
	instMu   sync.Mutex
	instAt   time.Time
	instLast bool
)

// Installed reports whether the background service is registered (cached for a minute;
// the app polls this and probing it means launching a helper program).
func Installed() bool {
	instMu.Lock()
	defer instMu.Unlock()
	if time.Since(instAt) < time.Minute {
		return instLast
	}
	instLast, instAt = installed(), time.Now()
	return instLast
}

// Forget drops the cached Installed() answer (after install/uninstall).
func Forget() { instMu.Lock(); instAt = time.Time{}; instMu.Unlock() }

func installed() bool {
	switch runtime.GOOS {
	case "darwin":
		_, err := os.Stat("/Library/LaunchDaemons/" + label + ".plist")
		return err == nil
	case "linux":
		_, err := os.Stat("/etc/systemd/system/lanlens-agent.service")
		return err == nil
	case "windows":
		return sysexec.Command("schtasks", "/Query", "/TN", "LANLens Agent").Run() == nil
	}
	return false
}

// InstallElevated asks the OS for admin rights (password / UAC prompt) and runs `exe service install`.
func InstallElevated(exe string, extra ...string) error {
	exe, _ = filepath.Abs(exe)
	args := append([]string{"service", "install"}, extra...)
	switch runtime.GOOS {
	case "darwin":
		q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
		parts := []string{q(exe)}
		for _, a := range args {
			parts = append(parts, q(a))
		}
		script := fmt.Sprintf(`do shell script %q with administrator privileges with prompt "LANLens needs permission to scan your network in the background."`,
			strings.Join(parts, " "))
		return run("osascript", "-e", script)
	case "linux":
		return run("pkexec", append([]string{exe}, args...)...)
	case "windows":
		ps := fmt.Sprintf(`Start-Process -FilePath '%s' -ArgumentList '%s' -Verb RunAs -Wait -WindowStyle Hidden`,
			strings.ReplaceAll(exe, "'", "''"), strings.Join(args, " "))
		return run("powershell", "-NoProfile", "-Command", ps)
	}
	return fmt.Errorf("unsupported OS")
}

func xmlArgs(args []string) string {
	var b strings.Builder
	for _, a := range args {
		b.WriteString("<string>")
		b.WriteString(strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(a))
		b.WriteString("</string>")
	}
	return b.String()
}
