package policy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Version managers put shims on PATH that pick the tool's version only
// when they start (gaps F59). Inside the sandbox a shim cannot start the
// tool: the shim folder and the manager's installs sit in the hidden home.
// So a preset asks the manager on the host which binary the shim would
// start and starts that one. Every manager here answers `MANAGER which NAME`.
//
// A shim is one of two kinds:
//   - a link to the manager's own binary (mise, volta-shim);
//   - a script that execs `MANAGER exec NAME` (asdf, pyenv, rbenv, nodenv,
//     goenv).
type shimManager struct {
	name string
	// target: base name a link shim resolves to; "" for script shims.
	target string
	// fix names the command that sets a global version.
	fix string
	// dirs: the config, data, plugin and cache folders the manager reads
	// or runs code from on `which` (mise [env] templates, asdf plugin
	// scripts, pyenv hooks), as env var or home-relative default; *_ROOT
	// managers also use the folder they are installed in (managerRoot).
	dirs []envDir
}

// envDir is $Env when set, else Default below home ("" Env: always Default).
type envDir struct{ Env, Default string }

var shimManagers = []shimManager{
	{name: "mise", target: "mise", fix: "mise use -g %s", dirs: []envDir{
		{"MISE_DATA_DIR", ".local/share/mise"}, {"MISE_CONFIG_DIR", ".config/mise"},
		{"MISE_CACHE_DIR", ".cache/mise"}, {"MISE_STATE_DIR", ".local/state/mise"},
		{"MISE_GLOBAL_CONFIG_FILE", ".config/mise/config.toml"}, {"", ".mise.toml"}, {"", ".tool-versions"}}},
	{name: "volta", target: "volta-shim", fix: "volta install %s", dirs: []envDir{{"VOLTA_HOME", ".volta"}}},
	{name: "asdf", fix: "asdf set --home %s VERSION", dirs: []envDir{
		{"ASDF_DATA_DIR", ".asdf"}, {"ASDF_CONFIG_FILE", ".asdfrc"}, {"", ".tool-versions"}}},
	{name: "pyenv", fix: "pyenv global VERSION", dirs: []envDir{{"PYENV_ROOT", ".pyenv"}}},
	{name: "rbenv", fix: "rbenv global VERSION", dirs: []envDir{{"RBENV_ROOT", ".rbenv"}}},
	{name: "nodenv", fix: "nodenv global VERSION", dirs: []envDir{{"NODENV_ROOT", ".nodenv"}}},
	{name: "goenv", fix: "goenv global VERSION", dirs: []envDir{{"GOENV_ROOT", ".goenv"}}},
}

// managerDirs are the folders m reads or runs code from (shimManager.dirs);
// manager is its resolved binary. A *_ROOT manager lives in ROOT/bin or
// ROOT/libexec, so that ROOT counts too (plugins, hooks).
func managerDirs(m shimManager, manager, home string) []string {
	var dirs []string
	for _, d := range m.dirs {
		if v := os.Getenv(d.Env); d.Env != "" && v != "" {
			dirs = append(dirs, v)
		} else {
			dirs = append(dirs, filepath.Join(home, filepath.FromSlash(d.Default)))
		}
	}
	if m.target == "" && m.name != "asdf" {
		if parent := filepath.Dir(manager); slices.Contains([]string{"bin", "libexec"}, filepath.Base(parent)) {
			dirs = append(dirs, filepath.Dir(parent))
		}
	}
	return dirs
}

// overlaps reports whether a writable folder is one of dirs, inside one, or
// holds one.
func overlaps(dirs, writable []string) (string, bool) {
	for _, d := range dirs {
		for _, w := range writable {
			for _, a := range []string{filepath.Clean(d), realPath(d)} {
				for _, b := range []string{filepath.Clean(w), realPath(w)} {
					if Within(a, b) || Within(b, a) {
						return d, true
					}
				}
			}
		}
	}
	return "", false
}

// shimExec finds `[exec] [path/]MANAGER exec` in a script shim:
// asdf `exec asdf exec "node" "$@"`, pyenv `exec "/u/.pyenv/libexec/pyenv" exec "$program" "$@"`.
var shimExec = regexp.MustCompile(`(?m)exec\s+"?((?:[^\s"]*/)?(asdf|pyenv|rbenv|nodenv|goenv))"?\s+exec\b`)

// ShimManager names the version manager whose shim bin is ("" for none).
func ShimManager(bin string) string {
	m, _, ok := findShim(bin)
	if !ok {
		return ""
	}
	return m.name
}

// errNotShim: bin is no known shim, so ShimTool has nothing to resolve.
var errNotShim = errors.New("not a version manager shim")

// findShim returns bin's manager and the manager binary to ask, or ok false
// when bin is no known shim. A script shim is read only when small.
func findShim(bin string) (m shimManager, manager string, ok bool) {
	real := realPath(bin)
	base := strings.TrimSuffix(filepath.Base(real), ".exe")
	for _, m := range shimManagers {
		if m.target == "" || base != m.target {
			continue
		}
		if m.target == m.name {
			return m, real, true
		}
		// volta-shim: ask the volta next to it.
		if v := filepath.Join(filepath.Dir(real), m.name); isFile(v) {
			return m, v, true
		}
		if v, err := exec.LookPath(m.name); err == nil {
			return m, v, true
		}
		return m, "", true
	}
	f, err := os.Open(real)
	if err != nil {
		return shimManager{}, "", false
	}
	defer f.Close()
	head, _ := io.ReadAll(io.LimitReader(f, 16<<10))
	if !bytes.HasPrefix(head, []byte("#!")) {
		return shimManager{}, "", false
	}
	sub := shimExec.FindSubmatch(head)
	if sub == nil {
		return shimManager{}, "", false
	}
	for _, m := range shimManagers {
		if m.name != string(sub[2]) {
			continue
		}
		if path := string(sub[1]); filepath.IsAbs(path) {
			return m, path, true
		}
		if v, err := exec.LookPath(m.name); err == nil {
			return m, v, true
		}
		return m, "", true
	}
	return shimManager{}, "", false
}

func isFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}

// ShimTool returns the binary a version manager's shim bin (found on PATH
// for name) would start, asked with `MANAGER which NAME` on the host, with a
// time limit and in / like HostOpenCode: the project's version files are
// untrusted, so the global version counts. Neither the shim, the manager,
// its config, data and plugin folders (managerDirs) nor the tool may sit in
// a folder the sandbox can write (that would run planted code on the host). The error says why a shim cannot be resolved;
// IsShim tells it from "not a shim".
func ShimTool(bin, name, home string, writable []string) (string, error) {
	name = filepath.Base(name)
	m, manager, ok := findShim(bin)
	if !ok || name == m.name {
		return "", errNotShim
	}
	if manager == "" {
		return "", fmt.Errorf("%s is a %s shim, and %s is not found on PATH", bin, m.name, m.name)
	}
	if _, ok := HostRunnable(bin, writable); !ok {
		return "", fmt.Errorf("%s is a %s shim in a folder the sandbox can write: not run on the host; install %s outside it", bin, m.name, name)
	}
	manager, ok = HostRunnable(manager, writable)
	if !ok {
		return "", fmt.Errorf("%s for the shim %s is in a folder the sandbox can write: not run on the host", m.name, bin)
	}
	if dir, bad := overlaps(managerDirs(m, manager, home), writable); bad {
		return "", fmt.Errorf("%s is a %s shim, and %s, which %s reads or runs code from, is in a folder the sandbox can write: not run on the host", bin, m.name, dir, m.name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, manager, "which", name)
	cmd.Dir = "/"
	// A child (a manager's plugin) may keep stdout open after the kill.
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return "", fmt.Errorf("%s is a %s shim, and `%s which %s` did not answer in 10 s", bin, m.name, m.name, name)
	}
	path := strings.TrimSpace(string(out))
	if err != nil || !filepath.IsAbs(path) || !isFile(path) {
		fix := m.fix
		if strings.Contains(fix, "%s") {
			fix = fmt.Sprintf(fix, name)
		}
		return "", fmt.Errorf("%s is a %s shim, and `%s which %s` (global version; a project pin does not count) names no binary; fix: `%s`", bin, m.name, m.name, name, fix)
	}
	if _, ok := HostRunnable(path, writable); !ok {
		return "", fmt.Errorf("%s starts %s from %s, a folder the sandbox can write: not run on the host", m.name, name, path)
	}
	return path, nil
}

// IsShim reports whether a ShimTool error is about a shim (one a run cannot
// start), not "bin is no shim".
func IsShim(err error) bool {
	return err != nil && !errors.Is(err, errNotShim)
}
