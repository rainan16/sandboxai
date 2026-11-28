package policy

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// fakeShim builds a claude shim of the given manager in dir and returns the
// PATH that finds it. The fake manager answers `which claude` with tool
// (fails when tool is "") and appends its working folder to dir/called on
// each call.
func fakeShim(t *testing.T, dir, kind, tool string) string {
	t.Helper()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	answer := "exit 1"
	if tool != "" {
		answer = `[ "$1 $2" = "which claude" ] && pwd >> "` + filepath.Join(dir, "called") + `" && echo ` + tool
	}
	manager := "#!/bin/sh\n" + answer + "\n"
	shims := filepath.Join(dir, "shims")
	switch kind {
	case "mise": // link to the manager itself
		write(filepath.Join(dir, "mise"), manager)
		link(filepath.Join(dir, "mise"), filepath.Join(shims, "claude"))
	case "volta": // link to volta-shim, volta next to it
		write(filepath.Join(dir, "volta-shim"), "\x7fELF")
		write(filepath.Join(dir, "volta"), manager)
		link(filepath.Join(dir, "volta-shim"), filepath.Join(shims, "claude"))
	case "asdf": // script, manager found on PATH
		write(filepath.Join(dir, "asdf"), manager)
		write(filepath.Join(shims, "claude"), "#!/usr/bin/env bash\n# asdf-plugin: claude 1.0\nexec asdf exec \"claude\" \"$@\"\n")
	case "pyenv": // script naming the manager by path, not on PATH
		write(filepath.Join(dir, "libexec", "pyenv"), manager)
		write(filepath.Join(shims, "claude"), "#!/usr/bin/env bash\nset -e\nprogram=\"${0##*/}\"\nexec \""+filepath.Join(dir, "libexec", "pyenv")+"\" exec \"$program\" \"$@\"\n")
		return shims
	default:
		t.Fatalf("kind %s", kind)
	}
	return shims + string(os.PathListSeparator) + dir
}

func TestOpenAgentBinaryShim(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script shims")
	}
	home := realPath(t.TempDir())
	outside := realPath(t.TempDir())
	work := filepath.Join(home, "work")
	inHome := filepath.Join(home, ".local", "share", "mise", "installs", "claude", "9.9.9", "claude")
	outTool := filepath.Join(outside, "opt", "claude")
	versioned := filepath.Join(outside, "opt", "versions", "2.1.300")
	inWork := filepath.Join(work, "tools", "claude")
	for _, f := range []string{inHome, outTool, versioned, inWork} {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("\x7fELF"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	outLink := filepath.Join(outside, "opt", "bin", "claude")
	if err := os.MkdirAll(filepath.Dir(outLink), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(versioned, outLink); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name, dir, tool string
		want            string // argv[0]: "link" = started through the agent link
		called          bool
	}{
		{"tool in home", filepath.Join(outside, "a"), inHome, "link", true},
		{"tool outside home", filepath.Join(outside, "b"), outTool, outTool, true},
		// By the path the manager names, not its versioned target (process name).
		{"tool link outside home", filepath.Join(outside, "d"), outLink, outLink, true},
		{"manager names none", filepath.Join(outside, "c"), "", "claude", false},
		// A tool the agent could have planted is not started for the shim.
		{"tool in workdir", filepath.Join(outside, "e"), inWork, "claude", true},
		// mise in home names no tool: no link to mise, mise not opened.
		{"unresolved shim in home", filepath.Join(home, ".local", "mise-bin"), "", "claude", false},
		// Shim and manager planted in the workdir: never run on the host.
		{"shim in workdir", filepath.Join(work, "bin"), inHome, "claude", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("PATH", fakeShim(t, c.dir, "mise", c.tool))
			p := Policy{Workdir: work}
			argv := p.openAgentBinary(home, []string{"claude", "-p", "hi"})
			p.hostBinary(home, "claude") // a preset's host check: no second call
			want := c.want
			if want == "link" {
				want = filepath.Join(agentLinkDir(home, inHome), "claude")
				if !slices.Contains(p.ReadOnly, inHome) {
					t.Errorf("read-only %q, want the tool %s", p.ReadOnly, inHome)
				}
			}
			if !slices.Equal(argv, []string{want, "-p", "hi"}) {
				t.Errorf("argv %q, want %s -p hi", argv, want)
			}
			if c.want == "claude" && (len(p.AgentLinks) != 0 || len(p.ReadOnly) != 0) {
				t.Errorf("links %q, read-only %q: want none", p.AgentLinks, p.ReadOnly)
			}
			b, err := os.ReadFile(filepath.Join(c.dir, "called"))
			if (err == nil) != c.called {
				t.Fatalf("manager called: %v, want %v", err == nil, c.called)
			}
			// Asked in /, never in the project (its version files are untrusted).
			if c.called && string(b) != "/\n" {
				t.Errorf("manager calls %q, want one in /", b)
			}
		})
	}
}

func TestShimTool(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script shims")
	}
	for _, kind := range []string{"mise", "volta", "asdf", "pyenv"} {
		t.Run(kind, func(t *testing.T) {
			dir := realPath(t.TempDir())
			path := fakeShim(t, dir, kind, "/bin/sh")
			t.Setenv("PATH", path)
			shim := filepath.Join(dir, "shims", "claude")
			if got, err := ShimTool(shim, "claude", t.TempDir(), nil); got != "/bin/sh" || err != nil {
				t.Errorf("ShimTool = %q, %v; want /bin/sh", got, err)
			}
			// Shim in a writable folder: refused, the manager is not run again.
			if _, err := ShimTool(shim, "claude", t.TempDir(), []string{filepath.Join(dir, "shims")}); !IsShim(err) || !strings.Contains(err.Error(), "can write") {
				t.Errorf("writable shim: %v", err)
			}
			// Manager in a writable folder (the shim is not): refused too.
			mgr := filepath.Join(dir, kind)
			if kind == "pyenv" {
				mgr = filepath.Join(dir, "libexec")
			}
			if kind != "mise" { // mise's shim links to the manager: covered above
				if _, err := ShimTool(shim, "claude", t.TempDir(), []string{mgr}); !IsShim(err) || !strings.Contains(err.Error(), "can write") {
					t.Errorf("writable manager: %v", err)
				}
			}
			if b, _ := os.ReadFile(filepath.Join(dir, "called")); string(b) != "/\n" {
				t.Errorf("manager calls %q, want one in /", b)
			}
		})
	}
	// The manager's own config, data and plugin folders: a writable one
	// (a grant) could make `which` run planted code.
	t.Run("writable manager folders", func(t *testing.T) {
		home := realPath(t.TempDir())
		for _, c := range []struct{ kind, writable string }{
			{"mise", filepath.Join(home, ".config")},                 // holds ~/.config/mise
			{"mise", filepath.Join(home, ".local", "share", "mise")}, // data: plugins
			{"asdf", filepath.Join(home, ".asdf", "plugins")},        // inside ~/.asdf
			{"asdf", filepath.Join(home, ".tool-versions")},          // global versions
			{"pyenv", "ROOT"}, // the folder pyenv is installed in
		} {
			dir := realPath(t.TempDir())
			t.Setenv("PATH", fakeShim(t, dir, c.kind, "/bin/sh"))
			w := c.writable
			if w == "ROOT" {
				w = dir
				if _, err := ShimTool(filepath.Join(dir, "shims", "claude"), "claude", home, []string{filepath.Join(home, "other")}); err != nil {
					t.Fatalf("pyenv, nothing writable: %v", err)
				}
			}
			_, err := ShimTool(filepath.Join(dir, "shims", "claude"), "claude", home, []string{w})
			if !IsShim(err) || !strings.Contains(err.Error(), "can write") {
				t.Errorf("%s, writable %s: %v, want refused", c.kind, w, err)
			}
		}
		t.Setenv("MISE_DATA_DIR", filepath.Join(home, "elsewhere"))
		dir := realPath(t.TempDir())
		t.Setenv("PATH", fakeShim(t, dir, "mise", "/bin/sh"))
		if _, err := ShimTool(filepath.Join(dir, "shims", "claude"), "claude", home, []string{filepath.Join(home, "elsewhere")}); !IsShim(err) {
			t.Errorf("MISE_DATA_DIR writable: %v, want refused", err)
		}
	})
	t.Run("names none", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("PATH", fakeShim(t, dir, "asdf", ""))
		_, err := ShimTool(filepath.Join(dir, "shims", "claude"), "claude", t.TempDir(), nil)
		if !IsShim(err) || !strings.Contains(err.Error(), "asdf set --home claude VERSION") {
			t.Errorf("err %v, want the asdf fix", err)
		}
	})
	t.Run("not a shim", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("PATH", fakeShim(t, dir, "mise", "/bin/sh"))
		plain := filepath.Join(dir, "plain")
		if err := os.WriteFile(plain, []byte("#!/bin/sh\nexec claude \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct{ bin, name string }{
			{filepath.Join(dir, "mise"), "mise"}, // the manager itself
			{"/bin/sh", "claude"},                // a plain binary
			{plain, "claude"},                    // a script without a manager exec
		} {
			if got, err := ShimTool(c.bin, c.name, t.TempDir(), nil); got != "" || IsShim(err) {
				t.Errorf("ShimTool(%s, %s) = %q, %v; want not a shim", c.bin, c.name, got, err)
			}
		}
	})
}
