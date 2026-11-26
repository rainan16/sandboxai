package main

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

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

// Only empty 0444 regular files count as srt leftovers (F57).
func TestLeftoverStubs(t *testing.T) {
	dir := t.TempDir()
	mk := func(name, content string, perm os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), perm); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, name), perm); err != nil {
			t.Fatal(err)
		}
	}
	mk("keybindings.json", "", 0o444)
	mk("settings.json", "{}\n", 0o444)
	mk("empty-writable", "", 0o644)
	if err := os.Mkdir(filepath.Join(dir, "commands"), 0o555); err != nil {
		t.Fatal(err)
	}
	got := leftoverStubs([]string{dir, filepath.Join(dir, "missing")})
	if want := []string{filepath.Join(dir, "keybindings.json")}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
