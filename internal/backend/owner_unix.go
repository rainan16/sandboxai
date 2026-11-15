//go:build unix

package backend

import (
	"os"
	"syscall"
)

// fileOwner returns the owner's uid.
func fileOwner(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
