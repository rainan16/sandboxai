//go:build darwin || linux

package platform

import (
	"syscall"
	"unsafe"
)

// InForeground reports whether this process is in the foreground process
// group of its controlling terminal, i.e. whether a Ctrl-C typed there
// reaches it (and the commands it started). False without a terminal (CI,
// cron) and for background jobs, e.g. under `timeout` or `cmd &`.
func InForeground() bool {
	fd, err := syscall.Open("/dev/tty", syscall.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	return isForeground(fd)
}

// isForeground reports whether fd is a terminal whose foreground process
// group is ours.
func isForeground(fd int) bool {
	var pgrp int32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TIOCGPGRP, uintptr(unsafe.Pointer(&pgrp)))
	return errno == 0 && int(pgrp) == syscall.Getpgrp()
}
