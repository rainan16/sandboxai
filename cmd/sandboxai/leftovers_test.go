//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rainan16/sandboxai/internal/backend"
)

// stubDir makes a folder with one leftover (empty, 0444) and files that are
// not one.
func stubDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	mk := func(name, content string, perm os.FileMode) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, perm); err != nil {
			t.Fatal(err)
		}
	}
	mk("keybindings.json", "", 0o444)
	mk("narrowed", "", 0o400) // umask 077
	mk("settings.json", "{}\n", 0o444)
	mk("empty-writable", "", 0o644)
	if err := os.Mkdir(filepath.Join(dir, "commands"), 0o555); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Only empty regular files with mode 0444 or less count as srt leftovers (F57).
func TestLeftoverStubs(t *testing.T) {
	dir := stubDir(t)
	var paths []string
	for _, n := range []string{"keybindings.json", "settings.json", "empty-writable", "commands", "narrowed", "missing"} {
		paths = append(paths, filepath.Join(dir, n))
	}
	got := leftoverStubs(paths)
	if want := []string{filepath.Join(dir, "keybindings.json"), filepath.Join(dir, "narrowed")}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// --fix-leftovers asks once, keeps a file a running sandbox has mounted and
// removes only leftovers.
func TestFixLeftovers(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".claude")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale, live := filepath.Join(dir, "keybindings.json"), filepath.Join(dir, "commands")
	for _, f := range []string{stale, live} {
		if err := os.WriteFile(f, nil, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(t.TempDir())
	mounts := func() (map[string]bool, error) { return map[string]bool{live: true}, nil }

	var out bytes.Buffer
	if code := fixLeftovers(strings.NewReader("n\n"), &out, true, mounts); code != 0 {
		t.Fatalf("answer n: code %d", code)
	}
	if !backend.IsStub(stale) || !strings.Contains(out.String(), "nothing removed") {
		t.Fatalf("answer n removed something: %s", out.String())
	}
	if code := fixLeftovers(strings.NewReader("y\n"), &bytes.Buffer{}, false, mounts); code == 0 {
		t.Error("no terminal: want a refusal")
	}
	out.Reset()
	if code := fixLeftovers(strings.NewReader("y\n"), &out, true, mounts); code != 0 {
		t.Fatalf("answer y: code %d: %s", code, out.String())
	}
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Errorf("leftover still there: %v", err)
	}
	if !backend.IsStub(live) {
		t.Error("removed a file a running sandbox uses")
	}
	if !strings.Contains(out.String(), "kept "+live) || !strings.Contains(out.String(), "removed 1 file(s)") {
		t.Errorf("output: %s", out.String())
	}
}

// doctor checks only names srt or a preset protects: an empty read-only
// file of the user's (py.typed) is never a leftover; .git/hooks is (F57).
func TestLeftoverPathsNamesOnly(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	wd := t.TempDir()
	t.Chdir(wd)
	if err := os.Mkdir(filepath.Join(wd, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"py.typed", ".bashrc", ".git/hooks"} {
		if err := os.WriteFile(filepath.Join(wd, n), nil, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	got := leftoverStubs(leftoverPaths())
	slices.Sort(got)
	if want := []string{filepath.Join(wd, ".bashrc"), filepath.Join(wd, ".git", "hooks")}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// The mount table is read again after the answer: a run started while the
// question was open keeps its file. No mount table: refused, nothing removed.
func TestFixLeftoversRereadsMounts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".claude")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "keybindings.json")
	if err := os.WriteFile(f, nil, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	calls := 0
	later := func() (map[string]bool, error) {
		calls++
		if calls == 1 {
			return map[string]bool{}, nil
		}
		return map[string]bool{f: true}, nil
	}
	var out bytes.Buffer
	if code := fixLeftovers(strings.NewReader("y\n"), &out, true, later); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if !backend.IsStub(f) || !strings.Contains(out.String(), "removed 0 file(s)") {
		t.Errorf("removed a file a run mounted after the question: %s", out.String())
	}
	broken := func() (map[string]bool, error) { return nil, os.ErrPermission }
	if code := fixLeftovers(strings.NewReader("y\n"), &bytes.Buffer{}, true, broken); code == 0 || !backend.IsStub(f) {
		t.Error("unreadable mount table: want a refusal and the file kept")
	}
}
