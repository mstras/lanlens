//go:build !windows

package fp

import "os/exec"

func hideWindow(*exec.Cmd) {}
