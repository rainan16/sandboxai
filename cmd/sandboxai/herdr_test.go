package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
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
		{"bin from env", map[string]string{"HERDR_ENV": "1", "HERDR_PANE_ID": "w1:p1", "HERDR_BIN_PATH": "/opt/herdr"}, herdrPane{bin: "/opt/herdr", id: "w1:p1"}, true},
		{"bin on PATH", map[string]string{"HERDR_ENV": "1", "HERDR_PANE_ID": "w1:p1"}, herdrPane{bin: "herdr", id: "w1:p1"}, true},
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

// fakeHerdr is a herdr that prints version and logs every other call. It
// answers the first refuse calls with resume_not_accepted, as herdr does
// before it sees Claude in the pane; fail answers every call with another
// error.
func fakeHerdr(t *testing.T, version string, refuse int, fail bool) (herdrPane, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script as herdr")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	failing := "0"
	if fail {
		failing = "1"
	}
	script := "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'herdr " + version + "'; exit 0; fi\n" +
		"echo \"$*\" >> '" + log + "'\n[ " + failing + " = 1 ] && echo 'pane_not_found' && exit 1\n" +
		"[ $(wc -l < '" + log + "') -le " + strconv.Itoa(refuse) + " ] && echo 'resume_not_accepted' && exit 1\nexit 0\n"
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

func check(h herdrPane, flags []string, look func(string) (string, error)) (bool, []string) {
	return herdrCheck(context.Background(), h, resumeArgv(flags, "--resume", herdrTestID), self, look)
}

func fastRetry(t *testing.T, wait time.Duration) {
	oldRetry, oldWait := herdrRetry, herdrWait
	herdrRetry, herdrWait = time.Millisecond, wait
	t.Cleanup(func() { herdrRetry, herdrWait = oldRetry, oldWait })
}

// F14: the report names sandboxai's own source and a resume command that
// runs sandboxai with this run's flags, never plain claude.
//   - macOS: the session only (report-agent would hold the pane, and herdr
//     would show no working/idle state), retried until herdr sees Claude.
//   - Linux (hold): herdr never sees Claude, so one report-agent holds the
//     pane under sandboxai's own label with the command; released under
//     the same label.
func TestHerdrReport(t *testing.T) {
	fastRetry(t, time.Minute)
	cmd := " -- sandboxai run --strict claude --resume " + herdrTestID + "\n"
	for _, c := range []struct {
		name          string
		hold          bool
		refuse        int
		want, release string
	}{
		{"session", false, 2, strings.Repeat("pane report-agent-session w1:p2 --source sandboxai --agent claude"+cmd, 3),
			"pane release-agent w1:p2 --source sandboxai --agent claude\n"},
		{"hold", true, 0, "pane report-agent w1:p2 --source sandboxai --agent sandboxai --state unknown" + cmd,
			"pane release-agent w1:p2 --source sandboxai --agent sandboxai\n"},
		{"hold retried", true, 1, strings.Repeat("pane report-agent w1:p2 --source sandboxai --agent sandboxai --state unknown"+cmd, 2),
			"pane release-agent w1:p2 --source sandboxai --agent sandboxai\n"},
	} {
		h, log := fakeHerdr(t, "0.9.5", c.refuse, false)
		h.hold = c.hold
		argv := resumeArgv([]string{"--strict"}, "--resume", herdrTestID)
		if err := herdrReport(context.Background(), h, argv); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := calls(t, log); got != c.want {
			t.Errorf("%s: calls:\n%s\nwant:\n%s", c.name, got, c.want)
		}
		herdrRelease(h)
		if got := calls(t, log); got != c.want+c.release {
			t.Errorf("%s: release: %q, want %q", c.name, strings.TrimPrefix(got, c.want), c.release)
		}
	}
}

// The report retries any error (a busy herdr times out) and gives up after
// herdrWait with the last one, and when the run ends (ctx).
func TestHerdrReportFails(t *testing.T) {
	fastRetry(t, time.Second) // one fake herdr call takes ~0.1 s
	h, log := fakeHerdr(t, "0.9.5", 0, true)
	if err := herdrReport(context.Background(), h, nil); err == nil || !strings.Contains(err.Error(), "pane_not_found") {
		t.Errorf("other error: %v", err)
	}
	if n := strings.Count(calls(t, log), "\n"); n < 2 {
		t.Errorf("other error not retried: %d calls", n)
	}
	h, _ = fakeHerdr(t, "0.9.5", 1<<20, false)
	if err := herdrReport(context.Background(), h, nil); err == nil || !strings.Contains(err.Error(), "report-agent-session: resume_not_accepted") {
		t.Errorf("never accepted: %v", err)
	}
	h.hold = true
	if err := herdrReport(context.Background(), h, nil); err == nil || !strings.Contains(err.Error(), "pane report-agent: resume_not_accepted") {
		t.Errorf("hold never accepted: %v", err)
	}
	h.hold = false
	fastRetry(t, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := herdrReport(ctx, h, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// herdrReportAsync: a run that ends before herdr accepted the report stops
// the retries at once with context.Canceled (main.go shows no warning for
// that), without waiting for herdrWait. (The accepted case: TestHerdrReport.)
func TestHerdrReportAsync(t *testing.T) {
	fastRetry(t, time.Minute)
	h, log := fakeHerdr(t, "0.9.5", 1<<20, false)
	stop := herdrReportAsync(context.Background(), h, nil)
	for deadline := time.Now().Add(10 * time.Second); calls(t, log) == "" && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	if err := stop(); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("stop took %v", d)
	}
}

// Without a usable herdr or sandboxai on PATH nothing is reported and the
// warning says why; the run goes on.
func TestHerdrCheckRefused(t *testing.T) {
	for _, c := range []struct {
		name    string
		version string
		look    func(string) (string, error)
		args    []string
		warn    string
	}{
		{"old herdr", "0.9.4", onPath, nil, "0.9.5 or newer"},
		{"unknown version", "", onPath, nil, "0.9.5 or newer"},
		{"not on PATH", "0.9.5", offPath, nil, "not on PATH"},
		{"apostrophe", "0.9.5", onPath, []string{"--allow-read", "/x/it's"}, "apostrophe"},
	} {
		h, log := fakeHerdr(t, c.version, 0, false)
		ok, warn := check(h, c.args, c.look)
		if ok || !strings.Contains(strings.Join(warn, "\n"), c.warn) {
			t.Errorf("%s: ok %v, warn %q, want %q", c.name, ok, warn, c.warn)
		}
		if got := calls(t, log); got != "" {
			t.Errorf("%s: herdr called: %q", c.name, got)
		}
	}
	if _, warn := check(herdrPane{bin: filepath.Join(t.TempDir(), "none"), id: "w1:p2"}, nil, onPath); warn == nil {
		t.Error("missing herdr binary: no warning")
	}
	h, _ := fakeHerdr(t, "0.9.5", 0, false)
	if ok, warn := check(h, []string{"--strict"}, onPath); !ok || warn != nil {
		t.Errorf("usable: ok %v, warn %q", ok, warn)
	}
}

// Another sandboxai on PATH: reported, with a warning naming it.
func TestHerdrCheckOtherBinary(t *testing.T) {
	h, _ := fakeHerdr(t, "0.9.5", 0, false)
	other := filepath.Join(t.TempDir(), "sandboxai")
	if err := os.WriteFile(other, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	ok, warn := check(h, nil, func(string) (string, error) { return other, nil })
	if !ok || !strings.Contains(strings.Join(warn, "\n"), other) {
		t.Errorf("ok %v, warn %q", ok, warn)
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

// F14: doctor's herdr section: nothing without herdr, ok from 0.9.5, a
// warning below it, without sandboxai on PATH or with another one there.
func TestHerdrDoctor(t *testing.T) {
	ctx := context.Background()
	none := func(string) string { return "" }
	if got := herdrDoctor(ctx, none, self, offPath, false); got != nil {
		t.Errorf("no herdr: %v", got)
	}
	in := func(bin string) func(string) string {
		return func(k string) string {
			return map[string]string{"HERDR_ENV": "1", "HERDR_PANE_ID": "w1:p1", "HERDR_BIN_PATH": bin}[k]
		}
	}
	other := filepath.Join(t.TempDir(), "sandboxai")
	if err := os.WriteFile(other, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, version string
		look          func(string) (string, error)
		want          string // statuses and a detail part
	}{
		{"current", "0.9.5", onPath, "ok 0.9.5"},
		{"old", "0.9.4", onPath, "warn sandboxed Claude panes are not resumed after a herdr restart: herdr 0.9.4: it must be 0.9.5 or newer"},
		{"no sandboxai", "0.9.5", offPath, "warn sandboxed Claude panes are not resumed after a herdr restart: herdr resumes with `sandboxai`, which is not on PATH"},
		{"other sandboxai", "0.9.5", func(string) (string, error) { return other, nil }, "ok 0.9.5 (resumes sandboxed Claude panes inside after a restart)|warn herdr resumes with " + other},
	} {
		h, _ := fakeHerdr(t, c.version, 0, false)
		var got []string
		for _, n := range herdrDoctor(ctx, in(h.bin), self, c.look, false) {
			got = append(got, n.status+" "+n.detail)
		}
		want := strings.Split(c.want, "|")
		if len(got) != len(want) {
			t.Errorf("%s: got %q, want %q", c.name, got, want)
			continue
		}
		for i := range want {
			if !strings.HasPrefix(got[i], want[i]) {
				t.Errorf("%s: line %d = %q, want prefix %q", c.name, i, got[i], want[i])
			}
		}
	}
	// Installed but not running in it: herdr from PATH.
	h, _ := fakeHerdr(t, "0.9.5", 0, false)
	look := func(name string) (string, error) {
		if name == "herdr" {
			return h.bin, nil
		}
		return self, nil
	}
	if got := herdrDoctor(ctx, none, self, look, false); len(got) != 1 || got[0].status != "ok" {
		t.Errorf("herdr on PATH: %v", got)
	}
	// The running binary unknown: no comparison, no false warning.
	if got := herdrDoctor(ctx, none, "", look, false); len(got) != 1 {
		t.Errorf("self unknown: %v", got)
	}
	// Linux: resumed; herdr cannot see the agent, sandboxai passes its state.
	if got := herdrDoctor(ctx, in(h.bin), self, look, true); len(got) != 2 || got[0].status != "ok" || got[1].status != "info" || !strings.Contains(got[1].detail, "working/idle/blocked state comes from Claude hooks sandboxai adds") {
		t.Errorf("hold: %v", got)
	}
}

// The state hooks (Linux): valid Claude settings JSON, every hook writes
// one of herdr's states to the file, single-quoted; added right after the
// program, never over the user's own --settings or with a quote in the path.
func TestHerdrWithHooks(t *testing.T) {
	const path = "/tmp/sandboxai-herdr-1/state"
	argv := []string{"/x/claude", "--session-id", herdrTestID, "--", "--settings"}
	got, ok := herdrWithHooks(argv, path)
	if !ok || len(got) != len(argv)+2 || got[0] != "/x/claude" || got[1] != "--settings" || !slices.Equal(got[3:], argv[1:]) {
		t.Fatalf("added: %q %v", got, ok)
	}
	var s struct {
		Hooks map[string][]struct {
			Matcher string
			Hooks   []struct {
				Type, Command string
				Timeout       int
			}
		}
	}
	if err := json.Unmarshal([]byte(got[2]), &s); err != nil {
		t.Fatal(err)
	}
	n := 0
	for event, groups := range s.Hooks {
		for _, g := range groups {
			for _, h := range g.Hooks {
				n++
				state, ok := strings.CutPrefix(h.Command, "printf ")
				state, rest, _ := strings.Cut(state, " ")
				if !ok || h.Type != "command" || h.Timeout == 0 || !slices.Contains(herdrStates, state) || rest != "> '"+path+"'" {
					t.Errorf("%s %q: %+v", event, g.Matcher, h)
				}
			}
		}
	}
	if n != len(herdrHooks) || len(s.Hooks["Stop"]) != 1 || len(s.Hooks["PreToolUse"]) != 2 {
		t.Errorf("hooks: %d, want %d: %s", n, len(herdrHooks), got[2])
	}
	for _, a := range [][]string{{"claude", "--settings", "x.json"}, {"claude", "--settings={}"}, {}} {
		if got, ok := herdrWithHooks(a, path); ok || !slices.Equal(got, a) {
			t.Errorf("own settings %q: %q %v", a, got, ok)
		}
	}
	for _, p := range []string{"/tmp/it's/state", `/tmp/a\b/state`} {
		if _, ok := herdrWithHooks(argv, p); ok {
			t.Errorf("quote in path %q accepted", p)
		}
	}
}

// Only herdr's three states count; a link, a partial write or anything
// else the agent writes is no state.
func TestHerdrReadState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state")
	if got := herdrReadState(path); got != "" {
		t.Errorf("missing: %q", got)
	}
	for content, want := range map[string]string{"working": "working", "idle\n": "idle", "blocked": "blocked",
		"": "", "unknown": "", "work": "", "idle; rm -rf /": "", strings.Repeat("idle", 1000): ""} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := herdrReadState(path); got != want {
			t.Errorf("%.20q: %q, want %q", content, got, want)
		}
	}
	if runtime.GOOS != "windows" {
		other := filepath.Join(dir, "other")
		if err := os.WriteFile(other, []byte("idle"), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Remove(path)
		if err := os.Symlink(other, path); err != nil {
			t.Fatal(err)
		}
		if got := herdrReadState(path); got != "" {
			t.Errorf("link: %q", got)
		}
	}
}

// After the hold, every new state in the file goes to herdr with the hold's
// label and resume command, each once; repeats, junk and an unchanged file
// send nothing.
func TestHerdrRelay(t *testing.T) {
	fastRetry(t, time.Minute)
	old := herdrPoll
	herdrPoll = 5 * time.Millisecond
	t.Cleanup(func() { herdrPoll = old })
	h, log := fakeHerdr(t, "0.9.5", 0, false)
	h.hold = true
	h.state = filepath.Join(t.TempDir(), "state")
	argv := resumeArgv(nil, "--resume", herdrTestID)
	cmd := " -- sandboxai run claude --resume " + herdrTestID + "\n"
	report := func(state string) string {
		return "pane report-agent w1:p2 --source sandboxai --agent sandboxai --state " + state + cmd
	}
	stop := herdrReportAsync(context.Background(), h, argv)
	want := report("unknown")
	wait := func(what string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); calls(t, log) != want && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		if got := calls(t, log); got != want {
			t.Fatalf("%s: calls:\n%s\nwant:\n%s", what, got, want)
		}
	}
	wait("hold")
	for _, s := range []string{"idle", "working", "working", "junk", "blocked", "idle"} {
		if err := os.WriteFile(h.state, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if s != "junk" && !strings.HasSuffix(want, report(s)) {
			want += report(s)
		}
		wait(s)
		time.Sleep(4 * herdrPoll) // nothing more is sent
		wait(s + " again")
	}
	if err := stop(); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped: %v", err)
	}
}
