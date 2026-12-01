package agent

import "os"

// On Windows discovery needs no elevation; the scheduled-task service runs as SYSTEM and sets this.
func isPrivileged() bool { return os.Getenv("LANLENS_SERVICE") == "1" }
