package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const herdrTestID = "0b6a3a3e-6f4c-4a43-9f0e-2a1d6c7b8e90"

func TestHerdrFromEnv(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	for _, c := range []struct {
		name string
		env  map[string]string
		want herdrPane
		ok   bool
	}{
		{"not in herdr", map[string]string{}, herdrPane{}, false},
		{"no pane", map[string]string{"HERDR_ENV": "1"}, herdrPane{}, false},
		{"HERDR_ENV not 1", map[string]string{"HERDR_ENV": "0", "HERDR_PANE_ID": "w1:p1"}, herdrPane{}, false},
		{"bin from env", map[string]string{"HERDR_ENV": "1", "HERDR_PANE_ID": "w1:p1", "HERDR_BIN_PATH": "/opt/herdr"}, herdrPane{"/opt/herdr", "w1:p1"}, true},
		{"bin on PATH", map[string]string{"HERDR_ENV": "1", "HERDR_PANE_ID": "w1:p1"}, herdrPane{"herdr", "w1:p1"}, true},
	} {
		got, ok := herdrFromEnv(env(c.env))
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got %+v %v, want %+v %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestHerdrCheckArgv(t *testing.T) {
	got := resumeArgv([]string{"--allow-net", "example.com", "--strict"}, "--resume", herdrTestID)
	want := "sandboxai run --allow-net example.com --strict claude --resume " + herdrTestID
	if err := herdrCheckArgv(got); err != nil || strings.Join(got, " ") != want {
		t.Fatalf("got %q, %v; want %q", got, err, want)
	}
	for name, flags := range map[string][]string{
		"apostrophe":   {"--allow-read", "/tmp/it's"},
		"control char": {"--allow-read", "/tmp/a\nb"},
		"too many":     make([]string, herdrMaxArgs),
		"too long":     {"--allow-read", "/" + strings.Repeat("a", herdrMaxBytes)},
	} {
		if err := herdrCheckArgv(resumeArgv(flags, "--resume", herdrTestID)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHerdrVersion(t *testing.T) {
	for out, want := range map[string]string{
		"herdr 0.9.5\n": "0.9.5",
		"herdr v0.9.2":  "0.9.2",
		"something 1.0": "",
		"":              "",
	} {
		if got := herdrVersion(out); got != want {
			t.Errorf("herdrVersion(%q) = %q, want %q", out, got, want)
		}
	}
}

// fakeHerdr is a herdr that prints version and logs every other call.
func fakeHerdr(t *testing.T, version string, fail bool) (herdrPane, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script as herdr")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	exit := "0"
	if fail {
		exit = "1"
	}
	script := "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'herdr " + version + "'; exit 0; fi\n" +
		"echo \"$*\" >> '" + log + "'\n[ " + exit + " = 1 ] && echo 'resume_not_accepted' && exit 1\nexit 0\n"
	bin := filepath.Join(dir, "herdr")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return herdrPane{bin: bin, id: "w1:p2"}, log
}

func calls(t *testing.T, log string) string {
	t.Helper()
	b, err := os.ReadFile(log)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// self is the running sandboxai; onPath finds the same file.
var self = func() string { s, _ := os.Executable(); return s }()

func onPath(string) (string, error)  { return self, nil }
func offPath(string) (string, error) { return "", errors.New("not found") }

func report(h herdrPane, flags []string, look func(string) (string, error)) (bool, []string) {
	return herdrReport(context.Background(), h, resumeArgv(flags, "--resume", herdrTestID), self, look)
}

// F14: the report names sandboxai's own source and a resume
// command that runs sandboxai with this run's flags, never plain claude.
func TestHerdrReport(t *testing.T) {
	h, log := fakeHerdr(t, "0.9.5", false)
	held, warn := report(h, []string{"--strict"}, onPath)
	if !held || warn != nil {
		t.Fatalf("held %v, warn %q", held, warn)
	}
	want := "pane report-agent w1:p2 --source sandboxai --agent claude --state unknown" +
		" -- sandboxai run --strict claude --resume " + herdrTestID + "\n"
	if got := calls(t, log); got != want {
		t.Errorf("calls:\n%s\nwant:\n%s", got, want)
	}
	herdrRelease(h)
	if got := calls(t, log); !strings.HasSuffix(got, "pane release-agent w1:p2 --source sandboxai --agent claude\n") {
		t.Errorf("no release: %q", got)
	}
}

// Without a usable herdr or sandboxai on PATH nothing is reported and the
// warning says why; the run goes on.
func TestHerdrReportRefused(t *testing.T) {
	for _, c := range []struct {
		name    string
		version string
		fail    bool
		look    func(string) (string, error)
		args    []string
		warn    string
	}{
		{"old herdr", "0.9.1", false, onPath, nil, "0.9.2 or newer"},
		{"unknown version", "", false, onPath, nil, "0.9.2 or newer"},
		{"not on PATH", "0.9.5", false, offPath, nil, "not on PATH"},
		{"apostrophe", "0.9.5", false, onPath, []string{"--allow-read", "/x/it's"}, "apostrophe"},
		{"herdr refuses", "0.9.5", true, onPath, nil, "resume_not_accepted"},
	} {
		h, log := fakeHerdr(t, c.version, c.fail)
		held, warn := report(h, c.args, c.look)
		if held || !strings.Contains(strings.Join(warn, "\n"), c.warn) {
			t.Errorf("%s: held %v, warn %q, want %q", c.name, held, warn, c.warn)
		}
		if got := calls(t, log); got != "" && !c.fail {
			t.Errorf("%s: herdr called: %q", c.name, got)
		}
	}
	if _, warn := report(herdrPane{bin: filepath.Join(t.TempDir(), "none"), id: "w1:p2"}, nil, onPath); warn == nil {
		t.Error("missing herdr binary: no warning")
	}
}

// Another sandboxai on PATH: reported, with a warning naming it.
func TestHerdrReportOtherBinary(t *testing.T) {
	h, _ := fakeHerdr(t, "0.9.5", false)
	other := filepath.Join(t.TempDir(), "sandboxai")
	if err := os.WriteFile(other, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	held, warn := report(h, nil, func(string) (string, error) { return other, nil })
	if !held || !strings.Contains(strings.Join(warn, "\n"), other) {
		t.Errorf("held %v, warn %q", held, warn)
	}
}

// A warning on stderr does not hide herdr's version on stdout.
func TestHerdrVersionStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script as herdr")
	}
	bin := filepath.Join(t.TempDir(), "herdr")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho 'warning: old config' >&2\necho 'herdr 0.9.5'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := herdrPane{bin: bin}.call(context.Background(), "--version")
	if err != nil || herdrVersion(out) != "0.9.5" {
		t.Errorf("got %q, %v", out, err)
	}
}
