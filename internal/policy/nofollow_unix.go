//go:build !windows

package policy

import (
	"os"
	"syscall"
)

// oNoFollow makes open fail on a link at the last path element.
const oNoFollow = syscall.O_NOFOLLOW

// linkCount is the number of hard links to the file (1 if unknown).
func linkCount(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}
