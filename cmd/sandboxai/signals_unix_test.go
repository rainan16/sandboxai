//go:build !windows

package main

import (
	"syscall"
	"testing"
	"time"
)

// SIGINT is swallowed while an interactive command runs (the terminal
// already sent it to the command); otherwise it stops the run with 130.
func TestWatchSignals(t *testing.T) {
	for _, tc := range []struct {
		name        string
		interactive bool
		sig         syscall.Signal
		wantCancel  bool
	}{
		{"interactive SIGINT", true, syscall.SIGINT, false},
		{"script SIGINT", false, syscall.SIGINT, true},
		{"interactive SIGTERM", true, syscall.SIGTERM, true},
	} {
		cancelled := make(chan struct{}, 1)
		s, stop := watchSignals(func() { cancelled <- struct{}{} }, func() bool { return tc.interactive })
		s.running.Store(true)
		if err := syscall.Kill(syscall.Getpid(), tc.sig); err != nil {
			t.Fatal(err)
		}
		select {
		case <-cancelled:
		case <-time.After(300 * time.Millisecond):
		}
		code, ok := s.exitCode()
		stop()
		if ok != tc.wantCancel {
			t.Errorf("%s: cancelled = %v, want %v", tc.name, ok, tc.wantCancel)
		}
		if ok && code != 128+int(tc.sig) {
			t.Errorf("%s: exit code %d, want %d", tc.name, code, 128+int(tc.sig))
		}
	}
}
