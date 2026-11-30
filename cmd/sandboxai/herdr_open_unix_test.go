//go:build !windows

package main

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The agent can put a FIFO where the state file was: no state, and no hang
// (a plain open would wait for a writer, and stopHerdr for the relay).
func TestHerdrReadStateFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { done <- herdrReadState(path) }()
	select {
	case got := <-done:
		if got != "" {
			t.Errorf("fifo: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("herdrReadState blocked on a FIFO")
	}
}
