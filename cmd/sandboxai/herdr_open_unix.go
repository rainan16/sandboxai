//go:build !windows

package main

import (
	"os"
	"syscall"
)

// openState opens a file the agent can write without following a link and
// without blocking on a FIFO (herdrReadState checks it is a regular file).
func openState(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
