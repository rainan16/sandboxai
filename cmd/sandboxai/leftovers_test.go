//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
	mk("settings.json", "{}\n", 0o444)
	mk("empty-writable", "", 0o644)
	if err := os.Mkdir(filepath.Join(dir, "commands"), 0o555); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Only empty 0444 regular files count as srt leftovers (F57).
func TestLeftoverStubs(t *testing.T) {
	dir := stubDir(t)
	got := leftoverStubs([]string{dir, filepath.Join(dir, "missing")})
	if want := []string{filepath.Join(dir, "keybindings.json")}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseMountInfo(t *testing.T) {
	in := "1700 1688 8:32 /tmp/e /home/u/my\\040proj/.claude ro,nosuid - ext4 /dev/sdc rw\n" +
		"1701 1688 0:5 /null /home/u/.claude/keybindings.json ro - devtmpfs none rw\n\nshort line\n"
	got := parseMountInfo(in)
	want := []string{"/home/u/my proj/.claude", "/home/u/.claude/keybindings.json"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := unescapeOctal(`x\040`); got != "x " {
		t.Errorf("trailing escape: %q", got)
	}
	if got := unescapeOctal(`a\\b\04`); got != `a\\b\04` {
		t.Errorf("unescapeOctal kept no invalid escape: %q", got)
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
	if !isStub(stale) || !strings.Contains(out.String(), "nothing removed") {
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
	if !isStub(live) {
		t.Error("removed a file a running sandbox uses")
	}
	if !strings.Contains(out.String(), "kept "+live) || !strings.Contains(out.String(), "removed 1 file(s)") {
		t.Errorf("output: %s", out.String())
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
	if !isStub(f) || !strings.Contains(out.String(), "removed 0 file(s)") {
		t.Errorf("removed a file a run mounted after the question: %s", out.String())
	}
	broken := func() (map[string]bool, error) { return nil, os.ErrPermission }
	if code := fixLeftovers(strings.NewReader("y\n"), &bytes.Buffer{}, true, broken); code == 0 || !isStub(f) {
		t.Error("unreadable mount table: want a refusal and the file kept")
	}
}

// mountinfo lists resolved paths: a file found through a linked folder still
// matches its mount.
func TestSplitInUseResolvesLinks(t *testing.T) {
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "home")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	realDir, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	stale, inUse := splitInUse([]string{filepath.Join(link, "x.json")}, map[string]bool{filepath.Join(realDir, "x.json"): true})
	if len(stale) != 0 || len(inUse) != 1 {
		t.Errorf("stale %v, in use %v: want the linked path in use", stale, inUse)
	}
}
