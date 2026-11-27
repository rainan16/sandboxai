//go:build linux

package backend

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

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
	stale, inUse := SplitInUse([]string{filepath.Join(link, "x.json")}, map[string]bool{filepath.Join(realDir, "x.json"): true})
	if len(stale) != 0 || len(inUse) != 1 {
		t.Errorf("stale %v, in use %v: want the linked path in use", stale, inUse)
	}
}

// An unreadable mountinfo of this user's process fails closed; a process that
// exited, or another user's that hidepid denies, is skipped (F57).
func TestReadMountPointsFailsClosed(t *testing.T) {
	self := "1 2 0:1 / / rw - ext4 /dev/sda rw\n"
	files := map[string]error{
		"/proc/10/mountinfo": nil,
		"/proc/11/mountinfo": os.ErrNotExist,
		"/proc/12/mountinfo": syscall.ESRCH,
		"/proc/13/mountinfo": os.ErrPermission, // uid 0, hidepid
		"/proc/15/mountinfo": syscall.EINVAL,   // zombie
	}
	read := func(f string) ([]byte, error) {
		if f == "/proc/self/mountinfo" {
			return []byte(self), nil
		}
		if err := files[f]; err != nil {
			return nil, err
		}
		return []byte("1 2 0:1 / /home/u/.claude/keybindings.json ro - ext4 /dev/sda ro\n"), nil
	}
	owner := func(dir string) (int, bool) {
		if dir == "/proc/13" {
			return 0, true
		}
		return 1000, true
	}
	var list []string
	for f := range files {
		list = append(list, f)
	}
	slices.Sort(list)
	exists := func(string) bool { return true }
	m, err := readMountPoints(list, read, owner, exists, 1000)
	if err != nil || !m["/home/u/.claude/keybindings.json"] {
		t.Fatalf("got %v, %v", m, err)
	}
	files["/proc/14/mountinfo"] = os.ErrPermission // own process, denied
	if _, err := readMountPoints(append(list, "/proc/14/mountinfo"), read, owner, exists, 1000); err == nil {
		t.Error("own process's mountinfo unreadable: want an error")
	}
	unknown := func(string) (int, bool) { return 0, false }
	if _, err := readMountPoints([]string{"/proc/14/mountinfo"}, read, unknown, func(string) bool { return false }, 1000); err != nil {
		t.Errorf("gone process with unknown owner: %v", err)
	}
	if _, err := readMountPoints([]string{"/proc/14/mountinfo"}, read, unknown, exists, 1000); err == nil {
		t.Error("existing process with unknown owner, mountinfo denied: want an error")
	}
	if _, err := readMountPoints(nil, func(string) ([]byte, error) { return nil, os.ErrPermission }, owner, exists, 1000); err == nil {
		t.Error("unreadable /proc/self/mountinfo: want an error")
	}
}

// After a run, only files that were missing before, are stubs now and are
// not mounted by another run are removed; no mount table: none (F57).
func TestSweepStubs(t *testing.T) {
	dir := t.TempDir()
	stub, live, user := filepath.Join(dir, "keybindings.json"), filepath.Join(dir, "live"), filepath.Join(dir, "user")
	existing := filepath.Join(dir, "existing")
	if err := os.WriteFile(existing, nil, 0o444); err != nil {
		t.Fatal(err)
	}
	missing := missingPaths([]string{stub, live, user, existing, filepath.Join(dir, "**", ".env")})
	if want := []string{stub, live, user}; !slices.Equal(missing, want) {
		t.Fatalf("missing %v, want %v", missing, want)
	}
	for f, content := range map[string]string{stub: "", live: "", user: "{}"} {
		if err := os.WriteFile(f, []byte(content), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	// A missing folder: srt binds an empty folder at the first missing part.
	deep := filepath.Join(dir, ".claude", "commands")
	if got := missingPaths([]string{deep, filepath.Join(dir, ".claude", "agents")}); !slices.Equal(got, []string{filepath.Join(dir, ".claude")}) {
		t.Fatalf("missing folder: got %v", got)
	}
	if err := os.Mkdir(filepath.Join(dir, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	missing = append(missing, filepath.Join(dir, ".claude"))
	broken := func() (map[string]bool, error) { return nil, os.ErrPermission }
	var out bytes.Buffer
	sweepStubs(missing, broken, &out)
	if !IsStub(stub) || !strings.Contains(out.String(), "not removed") {
		t.Fatalf("no mount table: want nothing removed and a note, got %q", out.String())
	}
	out.Reset()
	sweepStubs(missing, func() (map[string]bool, error) { return map[string]bool{live: true}, nil }, &out)
	for _, f := range []string{stub, filepath.Join(dir, ".claude")} {
		if _, err := os.Lstat(f); !os.IsNotExist(err) {
			t.Errorf("%s not removed: %v", f, err)
		}
	}
	if !IsStub(live) || !IsStub(existing) {
		t.Error("removed a mounted or pre-existing file")
	}
	if b, _ := os.ReadFile(user); string(b) != "{}" {
		t.Error("removed a file with content")
	}
	if !strings.Contains(out.String(), "removed "+stub) {
		t.Errorf("output: %q", out.String())
	}
}
