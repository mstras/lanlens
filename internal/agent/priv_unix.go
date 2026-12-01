//go:build !windows

package agent

import "os"

func isPrivileged() bool { return os.Geteuid() == 0 }
