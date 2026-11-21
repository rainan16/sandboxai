package main

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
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

// `allow` refuses secret env names but can still remove one saved earlier.
func TestAllowEnvSecret(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = devnull, devnull
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()

	if code := cmdAllow([]string{"env", "GITHUB_TOKEN"}); code == 0 {
		t.Error("allow env GITHUB_TOKEN: exit code 0, want non-zero")
	}
	path, _ := policy.ConfigPath()
	if err := (policy.Config{Env: []string{"GITHUB_TOKEN", "FOO"}}).Save(path); err != nil {
		t.Fatal(err)
	}
	if code := cmdAllow([]string{"rm", "env", "GITHUB_TOKEN"}); code != 0 {
		t.Fatalf("allow rm: exit code %d", code)
	}
	cfg, err := policy.LoadConfig(path)
	if err != nil || !slices.Equal(cfg.Env, []string{"FOO"}) {
		t.Errorf("after rm: %v, env %v", err, cfg.Env)
	}
}

// `strict on|off` and `allow [rm] web-search` round-trip through the config.
func TestStrictAndWebSearch(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = devnull, devnull
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()

	path, _ := policy.ConfigPath()
	load := func() policy.Config {
		cfg, err := policy.LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	if cmdStrict([]string{"on"}) != 0 || cmdAllow([]string{"web-search"}) != 0 {
		t.Fatal("strict on / allow web-search failed")
	}
	if c := load(); !c.Strict || !c.AllowWebSearch {
		t.Errorf("after on: %+v", c)
	}
	if cmdStrict([]string{"off"}) != 0 || cmdAllow([]string{"rm", "web-search"}) != 0 {
		t.Fatal("strict off / allow rm web-search failed")
	}
	if c := load(); c.Strict || c.AllowWebSearch {
		t.Errorf("after off: %+v", c)
	}
	if runtime.GOOS == "linux" {
		// Refused on Linux: saved, it would make every run refuse (gap P6).
		if cmdAllow([]string{"local-ports"}) == 0 || load().AllowLocalPorts {
			t.Error("allow local-ports: not refused on Linux")
		}
	} else {
		if cmdAllow([]string{"local-ports"}) != 0 || !load().AllowLocalPorts {
			t.Error("allow local-ports not saved")
		}
		if cmdAllow([]string{"rm", "local-ports"}) != 0 || load().AllowLocalPorts {
			t.Error("allow rm local-ports not saved")
		}
	}
	if cmdStrict([]string{"maybe"}) == 0 {
		t.Error("strict maybe: exit code 0")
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

// Literal secrets in an OpenCode config are found; references, comments and
// empty values are not.
func TestOpenCodeSecrets(t *testing.T) {
	cfg := `{
  // "apiKey": "sk-commented",
  "provider": {"a": {"options": {"apiKey": "{env:A_KEY}"}}, "b": {"options": {"apiKey": "sk-literal",}}},
  /* "token": "x" */
  "mcp": {"m": {"headers": {"Authorization": "{file:~/.tok}"}, "environment": {"X": ""}}},
  "url": "http://a//b",
}`
	for in, want := range map[string][]string{
		cfg: {"apiKey"},
		`{"mcp":{"m":{"headers":{"Authorization":"Bearer x"}}}}`:              {"headers"},
		`{"mcp":{"x":{"oauth":{"clientId":"a","clientSecret":"s3cr3t"}}}}`:    {"clientSecret"},
		`{"provider":{"p":{"options":{"password":"{env:P}"}}}}`:               nil,
		`{"mcp":{"m":{"environment":{"NODE_ENV":"production","DEBUG":"1"}}}}`: nil,
		`{"mcp":{"m":{"environment":{"API_TOKEN":"t"}}}}`:                     {"environment"},
		`{"mcp":{"m":{"headers":{"x-api-key":"k"}}}}`:                         {"headers"},
		`{"mcp":{"m":{"headers":{"Accept":"text/plain"}}}}`:                   nil,
	} {
		if got, err := openCodeSecrets([]byte(in)); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: found %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := openCodeSecrets([]byte(`{"apiKey": "sk-x"`)); err == nil {
		t.Error("unparsable config: want an error, not silence")
	}
}

func TestClaudeModelID(t *testing.T) {
	for in, want := range map[string]string{"claude-fable-5-2": "claude-fable-5-2", " Claude-Opus-5-5[1m] ": "claude-opus-5-5",
		"opus": "", "fable[1m]": "", "my-gateway-opus": "", "": ""} {
		if got := claudeModelID(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestClaudeUpdateCommands(t *testing.T) {
	for in, want := range map[string]string{
		"/opt/homebrew/Caskroom/claude-code/2.1.311/claude":        "brew uninstall --cask claude-code; brew install --cask claude-code@latest",
		"/opt/homebrew/Caskroom/claude-code@latest/2.1.327/claude": "brew upgrade --cask claude-code@latest",
		"/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js":   "npm install -g @anthropic-ai/claude-code@latest",
		"/home/u/.local/share/claude/versions/2.1.311":             "claude update",
	} {
		if got := strings.Join(claudeUpdateCommands(in), "; "); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// A needle split across two read chunks is still found.
func TestFileContains(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bin")
	data := append(make([]byte, 1<<20-5), "xx claude-fable-5-2 claude-opus-5-5"...)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := fileContains(path, "claude-fable-5-2", "claude-opus-", "claude-fable-5-3")
	if err != nil || !got["claude-fable-5-2"] || !got["claude-opus-"] || got["claude-fable-5-3"] {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestOpenCodeVersion(t *testing.T) {
	for in, want := range map[string]string{"opencode v2.3.0\n": "2.3.0", "2.4.1": "2.4.1", "OpenCode 2.5.0-beta.1 (darwin)": "2.5.0-beta.1", "dev": ""} {
		if got := openCodeVersion.FindString(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// PATH entries in the account home are found; relative ones and look-alike
// siblings (/home/andi2) are not.
func TestPathUnder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix paths")
	}
	sep := string(os.PathListSeparator)
	for in, want := range map[string]string{
		"/usr/bin" + sep + "/home/andi/.local/bin" + sep + "/home/andi/.bun/bin": "/home/andi/.local/bin",
		"/home/andi":                         "/home/andi",
		"~/.dotnet/tools" + sep + "/usr/bin": "",
		"/home/andi2/bin":                    "",
		"":                                   "",
	} {
		if got := pathUnder("/home/andi", in); got != want {
			t.Errorf("pathUnder(%q) = %q, want %q", in, got, want)
		}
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
