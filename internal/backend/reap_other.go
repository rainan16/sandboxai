//go:build !linux

package backend

// Orphans of a killed srt are stopped on Linux only (F57, reap_linux.go).
func becomeSubreaper() func() { return func() {} }
func stopOrphans(string) bool { return false }

// SIGWINCH reaches the command straight from the terminal (F58, winch_linux.go).
func forwardWinch() (func(int), func()) { return func(int) {}, func() {} }
