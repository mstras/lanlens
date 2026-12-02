// Package sysexec runs helper programs (route, arp, ping, schtasks…) without flashing a
// console window on Windows, where the desktop app is a GUI process.
package sysexec

import "os/exec"

// Command is exec.Command with platform tweaks applied (see hide_windows.go).
func Command(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	hide(c)
	return c
}
