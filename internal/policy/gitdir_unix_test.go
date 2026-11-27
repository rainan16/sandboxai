//go:build !windows

package policy

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

// A FIFO the agent left must not block the snapshot.
func TestGitSnapshotFIFO(t *testing.T) {
	wd := gitRepo(t)
	before := GitSnapshot(wd)
	fifo := filepath.Join(wd, ".git", "remotes", "p")
	if err := os.MkdirAll(filepath.Dir(fifo), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan []string)
	go func() { ch, _ := before.Changed(wd); done <- ch }()
	select {
	case ch := <-done:
		if !slices.Contains(ch, fifo) {
			t.Errorf("FIFO not reported: %v", ch)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("snapshot blocked on a FIFO")
	}
}

// A gitlink whose <path>/.git is a FIFO must not block the snapshot either.
func TestGitSnapshotGitlinkFIFO(t *testing.T) {
	wd := gitRepo(t)
	before := GitSnapshot(wd)
	head := git(t, wd, "rev-parse", "HEAD")
	dotGit := filepath.Join(wd, "foo", ".git")
	if err := os.MkdirAll(filepath.Dir(dotGit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(dotGit, 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, wd, "update-index", "--add", "--cacheinfo", "160000,"+head+",foo")
	done := make(chan []string)
	go func() { ch, _ := before.Changed(wd); done <- ch }()
	select {
	case ch := <-done:
		if !slices.Contains(ch, dotGit) {
			t.Errorf("FIFO .git not reported: %v", ch)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("snapshot blocked on a gitlink FIFO")
	}
}
