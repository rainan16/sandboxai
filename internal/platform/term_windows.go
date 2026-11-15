package platform

import "syscall"

// InForeground reports whether this process has a console: Ctrl-C typed
// there reaches every process attached to it.
func InForeground() bool {
	var mode uint32
	for _, h := range []syscall.Handle{syscall.Stdin, syscall.Stdout, syscall.Stderr} {
		if syscall.GetConsoleMode(h, &mode) == nil {
			return true
		}
	}
	return false
}
