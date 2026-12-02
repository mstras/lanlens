package sysexec

import (
	"os/exec"
	"syscall"
)

// CREATE_NO_WINDOW: start console programs without allocating a console window.
const createNoWindow = 0x08000000

func hide(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}
