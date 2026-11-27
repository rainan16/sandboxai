package backend

import (
	"os"
	"syscall"
)

// fileOwner returns the owner uid of path (for /proc/PID: the process's user).
func fileOwner(path string) (int, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}
