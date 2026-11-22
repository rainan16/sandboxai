package main

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rainan16/sandboxai/internal/policy"
)

func TestMultiFlag(t *testing.T) {
	var m multi
	for _, v := range []string{"a, b", "", "c,,"} {
		if err := m.Set(v); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(m, multi{"a", "b", "c"}) {
		t.Fatalf("multi = %v", m)
	}
}

func TestAbsPath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	if got := absPath("~/x"); got != filepath.Join(home, "x") {
		t.Errorf("absPath(~/x) = %q", got)
	}
	if got := absPath("~"); got != home {
		t.Errorf("absPath(~) = %q", got)
	}
	if got := absPath("rel"); !filepath.IsAbs(got) {
		t.Errorf("absPath(rel) = %q, not absolute", got)
	}
}

// Bad input never reaches a backend: run exits non-zero instead of running unsandboxed.
func TestRunFailsClosed(t *testing.T) {
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	old := os.Stderr
	os.Stderr = devnull
	defer func() { os.Stderr = old }()

	for name, args := range map[string][]string{
		"bad flag":        {"--nope"},
		"unknown secret":  {"--dry-run", "--secret", "nope", "--", "true"},
		"secret env":      {"--dry-run", "--env", "GITHUB_TOKEN", "--", "true"},
		"write disk":      {"--dry-run", "--allow-write", "/", "--", "true"},
		"read home":       {"--dry-run", "--allow-read", "~", "--", "true"},
		"broad host":      {"--dry-run", "--allow-net", "*.com", "--", "true"},
		"broad host flag": {"--dry-run", "--allow-net", "*", "--", "true"},
	} {
		if code := cmdRun(args); code == 0 {
			t.Errorf("%s: exit code 0, want non-zero", name)
		}
	}

	// Started from the home directory, the workdir would be all of home.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(home)
	if code := cmdRun([]string{"--dry-run", "--", "true"}); code == 0 {
		t.Error("workdir = home: exit code 0, want non-zero")
	}
}

// -h/--help on any command prints the full help to stdout and exits 0; a
// bad flag is a usage error (2).
func TestSubcommandHelp(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	stdout, stderr := os.Stdout, os.Stderr
	defer func() { os.Stdout, os.Stderr = stdout, stderr }()
	os.Stderr = devnull

	// helpOut runs fn with stdout captured.
	helpOut := func(fn func() int) (int, string) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		out := make(chan string)
		go func() { b, _ := io.ReadAll(r); out <- string(b) }()
		os.Stdout = w
		code := fn()
		os.Stdout = stdout
		w.Close()
		return code, <-out
	}
	for name, run := range map[string]func([]string) int{
		"run": cmdRun, "doctor": cmdDoctor, "allow": cmdAllow, "strict": cmdStrict,
	} {
		for _, args := range [][]string{{"-h"}, {"--help"}} {
			code, out := helpOut(func() int { return run(args) })
			if code != 0 || !strings.Contains(out, "Usage:") {
				t.Errorf("%s %v = %d, stdout has Usage: %v", name, args, code, strings.Contains(out, "Usage:"))
			}
		}
	}
	for _, args := range [][]string{{"net", "-h"}, {"rm", "--help"}, {"help"}} {
		if code, out := helpOut(func() int { return cmdAllow(args) }); code != 0 || !strings.Contains(out, "Usage:") {
			t.Errorf("allow %v = %d, want help", args, code)
		}
	}
	// `help` as a later word is a value (folder named help), not a help request.
	t.Setenv("HOME", t.TempDir())
	if code, out := helpOut(func() int { return cmdAllow([]string{"write", "help"}) }); strings.Contains(out, "Usage:") {
		t.Errorf("allow write help = %d, printed help instead of saving", code)
	}
	if code := cmdRun([]string{"--bogus"}); code != 2 {
		t.Errorf("run --bogus = %d, want 2", code)
	}
}

// A run started below a hidden repo root gets the hint (F50); the repo root
// itself, a granted root and a root outside the hidden region do not.
func TestHiddenRepoRoot(t *testing.T) {
	home := t.TempDir()
	repo := filepath.Join(home, "repo")
	sub := filepath.Join(repo, "bin")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	hidden := []string{home}
	for name, tc := range map[string]struct {
		pol  policy.Policy
		want string
	}{
		"subfolder":   {policy.Policy{Workdir: sub, HideRead: hidden}, repo},
		"repo root":   {policy.Policy{Workdir: repo, HideRead: hidden}, ""},
		"read grant":  {policy.Policy{Workdir: sub, HideRead: hidden, ReadOnly: []string{repo}}, ""},
		"write grant": {policy.Policy{Workdir: sub, HideRead: hidden, ReadWrite: []string{home}}, ""},
		"not hidden":  {policy.Policy{Workdir: sub}, ""},
		"no repo":     {policy.Policy{Workdir: home, HideRead: hidden}, ""},
	} {
		if got := hiddenRepoRoot(tc.pol); got != tc.want {
			t.Errorf("%s: hiddenRepoRoot = %q, want %q", name, got, tc.want)
		}
	}
}
