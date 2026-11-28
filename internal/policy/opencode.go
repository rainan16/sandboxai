package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/rainan16/sandboxai/internal/platform"
)

// OpenCodeTestedVersion is the oldest OpenCode the preset was verified with.
// OpenCode 2 changed its config schema (`providers.NAME.settings`) and keeps
// credentials in its database; older versions do not work with this preset.
const OpenCodeTestedVersion = "2.3.0"

// OpenCodeDir is the sandbox's own OpenCode data, state and cache
// (XDG_DATA_HOME, XDG_STATE_HOME, XDG_CACHE_HOME inside): database, sessions,
// logs, downloaded tools. The host's stay hidden: its database holds every
// stored credential, and its data and cache dirs hold binaries and plugin
// packages the host runs, so the agent could plant code there.
func OpenCodeDir(home string) string {
	return filepath.Join(home, ".local", "state", "sandboxai", "opencode")
}

// openCodeNoteDir holds the sandbox note files OpenCode reads as
// instructions. Readable, not writable inside, and outside OpenCodeDir so the
// agent cannot plant a note (or a symlink) for a later run.
func openCodeNoteDir(home string) string {
	return filepath.Join(home, ".local", "state", "sandboxai", "opencode-notes")
}

// openCodeProviders are the model APIs the preset routes; the OpenCode
// integration id is the route preset name.
var openCodeProviders = []string{"anthropic", "openai"}

// OpenCodeHost are the host's own OpenCode dirs, where the host's XDG
// variables put them (OpenCode follows them; defaults below home).
type OpenCodeHost struct{ Config, Data, State, Cache string }

// OpenCodeHostDirs returns the host's OpenCode dirs.
func OpenCodeHostDirs(home string) OpenCodeHost {
	xdg := func(env string, def ...string) string {
		if v := os.Getenv(env); filepath.IsAbs(v) {
			return filepath.Join(v, "opencode")
		}
		return filepath.Join(append([]string{home}, append(def, "opencode")...)...)
	}
	return OpenCodeHost{
		Config: xdg("XDG_CONFIG_HOME", ".config"),
		Data:   xdg("XDG_DATA_HOME", ".local", "share"),
		State:  xdg("XDG_STATE_HOME", ".local", "state"),
		Cache:  xdg("XDG_CACHE_HOME", ".cache"),
	}
}

// HostOpenCode runs an OpenCode command on the host (outside the sandbox):
// bin is the agent's binary, so it asks the install that will run. It runs
// in / with a time limit, never in the project: OpenCode loads the project's
// config and plugins from its working directory, and those are untrusted.
func HostOpenCode(bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = "/"
	// A child (its background service) may keep stdout open after the kill.
	cmd.WaitDelay = 2 * time.Second
	return cmd.Output()
}

// srtWritable are folders srt makes writable in every run on its own
// (srt 0.0.83 SANDBOX_OWN_WRITE_PATHS and home convenience dirs); files
// there outlive the run.
func srtWritable(home string) []string {
	return []string{"/tmp/claude", "/private/tmp/claude", filepath.Join(home, ".npm", "_logs"), filepath.Join(home, ".claude", "debug")}
}

// SandboxWritable lists every folder a sandbox run could write and leave
// files in: the workdir, writable grants, the opencode preset's own dir and
// srt's own write paths. The run, `doctor` and `login` use it alike. A
// workdir no run accepts (/, ~, a parent of ~: `doctor` or `login` started
// there) is left out: no sandbox wrote in it, and as a prefix it would mark
// every binary under it as planted.
func SandboxWritable(workdir string, readWrite []string, home string) []string {
	var wd []string
	if ValidatePath(workdir) == nil {
		wd = []string{workdir}
	}
	return slices.Concat(wd, []string{OpenCodeDir(home)}, readWrite, srtWritable(home))
}

// HostRunnable returns the path the host may run bin by: the resolved
// binary, when neither bin's own path nor its target is in a writable folder
// (the agent could have planted the file or a symlink there for a later
// run). ok is false otherwise. Running the resolved path means a symlink
// swapped after the check is not followed.
func HostRunnable(bin string, writable []string) (string, bool) {
	real := realPath(bin)
	paths := []string{filepath.Clean(bin), filepath.Join(realPath(filepath.Dir(bin)), filepath.Base(bin)), real}
	for _, d := range writable {
		for _, dir := range []string{filepath.Clean(d), realPath(d)} {
			if slices.ContainsFunc(paths, func(p string) bool { return Within(p, dir) }) {
				return "", false
			}
		}
	}
	return real, true
}

// openCodeStored returns the OpenCode integrations with an API key stored on
// the host (`opencode auth login`) for binary bin, plus github-copilot when
// its OAuth login is stored. It reads no secret. A variable so tests do not
// run opencode.
var openCodeStored = func(bin string) map[string]bool {
	out, err := HostOpenCode(bin, "auth", "list", "--format", "json")
	if err != nil {
		return nil
	}
	var list []struct {
		ID          string `json:"id"`
		Connections []struct {
			Method string `json:"method"`
		} `json:"connections"`
	}
	if json.Unmarshal(out, &list) != nil {
		return nil
	}
	keys := map[string]bool{}
	for _, in := range list {
		for _, c := range in.Connections {
			if c.Method == "key" || in.ID == CopilotRoute && c.Method == "oauth" {
				keys[in.ID] = true
			}
		}
	}
	return keys
}

// CopilotRoute is GitHub Copilot's route and OpenCode integration id.
// OpenCode sends the stored GitHub OAuth token (gho_, no exchange) as
// "Authorization: Bearer" to the API. Its Copilot plugin only runs with an
// OAuth login in OpenCode's own store, so an env key cannot replace it
// (gaps F31).
const CopilotRoute = "github-copilot"

// CopilotUpstream is the default Copilot API. At start the route is pointed at
// the API the host login names (plan or enterprise host), read with its token
// (session.copilotRoute); if that fails, the run goes on without Copilot.
const CopilotUpstream = "https://api.githubcopilot.com"

// copilotPlaceholder is the Copilot login put into the sandbox's own OpenCode
// store: no real token, and the plugin's API base (metadata.apiEndpoint) is
// the route, where the proxy puts in the host's token. A fixed id, so a
// later import skips it as already present and a logout can name it.
func copilotPlaceholder() []byte {
	b, _ := json.Marshal([]map[string]any{{
		"id": copilotCredID, "integrationID": CopilotRoute, "label": "sandboxai", "active": true,
		"value": map[string]any{"type": "oauth", "methodID": "device", "refresh": Placeholder,
			"access": Placeholder, "expires": 0,
			"metadata": map[string]any{"apiEndpoint": "http://" + RouteHost(CopilotRoute)}},
	}})
	return b
}

const copilotCredID = "cred_01sandboxaicopilot00000000"

// copilotMarker (in the sandbox's data dir) says a placeholder login was
// imported, so a later run without a host login removes it again. The host
// only checks that it exists; the agent can fake it, which only costs a
// logout inside.
const copilotMarker = ".sandboxai-copilot"

// CopilotReadyEnv is set inside when the Copilot route came up at start
// (Route.ReadyEnv): only then does copilotWrap import the placeholder.
const CopilotReadyEnv = "SANDBOXAI_COPILOT"

// copilotWrap runs OpenCode behind a short shell step INSIDE the sandbox that
// imports or removes the placeholder login in the sandbox's own store.
// Never on the host: that store and its cache are sandbox-writable, and the
// host binary would load whatever the agent planted there (plugins, a crafted
// database). Imported once (marker); output dropped, a failure only leaves
// Copilot unavailable.
func copilotWrap(argv []string, seed bool, login string) []string {
	m := `"$XDG_DATA_HOME/` + copilotMarker + `"`
	warn := func(what string) string {
		return `echo "` + platform.Yellow(os.Stderr, "sandboxai: warning: GitHub Copilot "+what+" failed inside (OpenCode store); Copilot may not work in this run") + `" >&2`
	}
	// Seed: import when the session confirmed the route at start
	// (CopilotReadyEnv), every time (~0.4 s; OpenCode skips it when
	// present), so a lost placeholder comes back. A route that failed only
	// this time leaves the placeholder alone: other runs share the store.
	// Logout (the host has no login any more): then the store is asked;
	// the marker goes once the placeholder is gone (also when it was gone
	// before, so a failing logout cannot repeat forever) and stays only
	// while it is still there or the store cannot be read. The agent can fake or remove either; that only costs
	// its own Copilot.
	step := `if [ -n "$` + CopilotReadyEnv + `" ]; then "$0" --standalone auth import ` + ShellQuote(login) + ` </dev/null >/dev/null 2>&1 && : > ` + m + ` || ` + warn("setup") + `; fi`
	if !seed {
		step = `"$0" --standalone auth logout ` + CopilotRoute + ` ` + copilotCredID + ` </dev/null >/dev/null 2>&1; ` +
			`if out=$("$0" --standalone auth list --format json </dev/null 2>/dev/null) && ! printf '%s' "$out" | grep -q ` + copilotCredID + `; then rm -f ` + m + `; else ` + warn("cleanup") + `; fi`
	}
	return append([]string{"/bin/sh", "-c", step + `; exec "$0" "$@"`}, argv...)
}

// ShellQuote quotes s for sh.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// openCodeAgent: OpenCode 2.
//   - API: anthropic and openai, each when its key is set on the host
//     (ANTHROPIC_API_KEY / OPENAI_API_KEY) or stored with `opencode auth
//     login` (read on the host per run, session.HostSecret). The provider's
//     baseURL points at the route; inside, the key env var is a placeholder.
//   - GitHub Copilot: when its OAuth login is stored on the host, a
//     placeholder login is imported into the sandbox's own store, inside the
//     sandbox (copilotWrap), and the proxy puts in the real token
//     (CopilotRoute). Other providers and OAuth logins are
//     not routed.
//   - Files: the host config (~/.config/opencode) and install (~/.opencode)
//     are read-only, so the agent cannot change its own agents, plugins or
//     commands; data, state and cache are the sandbox's own (OpenCodeDir).
//   - Never attaches to the host's background service: --standalone, and the
//     service password files stay hidden.
func openCodeAgent(p *Policy, home string, argv []string) []string {
	providers := map[string]any{}
	dir := OpenCodeDir(home)
	bin := p.hostBinary(home, argv[0])
	hostBin, hostOK := "", false
	if bin != "" {
		hostBin, hostOK = HostRunnable(bin, SandboxWritable(p.Workdir, p.ReadWrite, home))
	}
	if bin != "" && !hostOK {
		fmt.Fprintf(os.Stderr, "sandboxai: %s is in a folder the sandbox can write: stored OpenCode keys are not read with it on the host; export ANTHROPIC_API_KEY / OPENAI_API_KEY instead\n", bin)
	}
	// Asked at most once, also when it fails (nil).
	var stored map[string]bool
	asked := false
	ask := func() map[string]bool {
		if !asked && hostOK {
			stored = openCodeStored(hostBin)
		}
		asked = true
		return stored
	}
	for _, name := range openCodeProviders {
		r := Presets[name]
		baseURL := map[string]any{"settings": map[string]any{"baseURL": "http://" + RouteHost(name) + "/v1"}}
		old, requested := p.route(name)
		if requested && !reflect.DeepEqual(old, r) {
			// The user's own route (--policy, e.g. a company gateway): kept,
			// OpenCode only gets pointed at it.
			providers[name] = baseURL
			continue
		}
		if os.Getenv(r.SecretFrom) == "" {
			ask()
			// Not stored: skip, unless --secret asked for it; then the run
			// stops at start with a message naming both ways to add a key.
			if !stored[name] && !(requested && hostOK) {
				continue
			}
			if hostOK {
				r.Source, r.Helper = "opencode-auth", hostBin
			}
		}
		p.SetRoute(r)
		providers[name] = baseURL
	}

	for _, sub := range []string{"data", "state", "cache"} {
		_ = os.MkdirAll(filepath.Join(dir, sub), 0o700)
	}
	p.ReadWrite = append(p.ReadWrite, dir)
	// Copilot: the login file sits with the notes (readable, not writable
	// inside); the import itself runs inside (copilotWrap).
	copilot, unseed, login := false, false, filepath.Join(openCodeNoteDir(home), "copilot-login.json")
	// An own route (--policy) gets the placeholder only when it takes the
	// token in Authorization, as OpenCode sends it: otherwise the placeholder
	// would go upstream, and the route may not be meant for OpenCode at all.
	// No logout either: a placeholder left by an earlier run stays and does
	// go upstream (not a secret; accepted, ADR 0016, 2026-11-18).
	own, hasOwn := p.route(CopilotRoute)
	ownOK := hasOwn && strings.EqualFold(own.Header, "Authorization")
	// Help, version and `debug paths` start no server and use no Copilot;
	// the import would need the server (F54): no route, login or setup.
	server := openCodeLocalPorts(argv) != ""
	if server && (ownOK || !hasOwn && ask()[CopilotRoute]) {
		err := os.MkdirAll(filepath.Dir(login), 0o700)
		if err == nil {
			err = writeAtomic(login, copilotPlaceholder())
		}
		if err != nil {
			platform.Warn(os.Stderr, "GitHub Copilot is not available inside: "+err.Error())
		} else {
			copilot = true
			p.ReadOnly = append(p.ReadOnly, login)
			if ownOK {
				// The user's own route (--policy): the placeholder points
				// OpenCode at it.
				own.ReadyEnv = CopilotReadyEnv
				p.SetRoute(own)
			} else {
				// Optional: a host login that cannot be used drops only Copilot.
				p.SetRoute(Route{Name: CopilotRoute, Upstream: CopilotUpstream, Header: "Authorization", Prefix: "Bearer ",
					Source: "opencode-auth", Helper: hostBin, Optional: true, ReadyEnv: CopilotReadyEnv})
			}
		}
	} else if server && !hasOwn && hostOK && stored != nil {
		// The host answered and has no Copilot login: a placeholder from an
		// earlier run goes. Not when unknown (no answer, host binary not
		// usable): other runs share the store and may still use it.
		if _, err := os.Lstat(filepath.Join(dir, "data", copilotMarker)); err == nil {
			unseed = true
		}
	}
	host := OpenCodeHostDirs(home)
	for _, d := range []string{host.Config, filepath.Join(home, ".opencode")} {
		if _, err := os.Stat(d); err == nil {
			p.ReadOnly = append(p.ReadOnly, d)
		}
	}
	// Hidden even if outside home or below a granted parent: the host
	// database (every stored credential) and service.json, the host service's
	// password (config: configured, state: running). With it and local ports
	// allowed the agent could drive the host service.
	p.Deny = append(p.Deny, filepath.Join(host.Config, "service.json"), host.State, host.Data)

	if p.SetEnv == nil {
		p.SetEnv = map[string]string{}
	}
	// The env allow list drops XDG_CONFIG_HOME: pass the host's on, so
	// OpenCode inside reads the same config as on the host.
	if v := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(v) {
		p.SetEnv["XDG_CONFIG_HOME"] = v
	}
	p.SetEnv["XDG_DATA_HOME"] = filepath.Join(dir, "data")
	p.SetEnv["XDG_STATE_HOME"] = filepath.Join(dir, "state")
	p.SetEnv["XDG_CACHE_HOME"] = filepath.Join(dir, "cache")
	p.SetEnv["OPENCODE_DISABLE_AUTOUPDATE"] = "1"
	// The model catalog: the host's copy, so models.dev need not be allowed.
	// Without one, OpenCode fetches it and lists only what it can reach.
	if models := filepath.Join(host.Cache, "models.json"); fileExists(models) {
		p.ReadOnly = append(p.ReadOnly, models)
		p.SetEnv["OPENCODE_MODELS_PATH"] = models
		p.SetEnv["OPENCODE_DISABLE_MODELS_FETCH"] = "1"
	}
	setOpenCodeConfig(p, map[string]any{"providers": providers})

	// Every command gets --standalone (a global flag, first), so none
	// attaches to the host's background service, whose tools run outside the
	// sandbox. Without it they would also try to start one inside and fail.
	// Added even if the user passed it too: "--standalone" later in argv may
	// be a prompt word or follow "--". A duplicate makes some commands fail,
	// which is visible and safe. `debug paths` alone rejects the flag; it
	// needs no server.
	if !(len(argv) > 1 && argv[1] == "--standalone" || openCodeDebugPaths(argv)) {
		argv = slices.Insert(slices.Clone(argv), 1, "--standalone")
	}
	if copilot || unseed {
		argv = copilotWrap(argv, copilot, login)
	}
	return argv
}

// openCodeLocalPorts: OpenCode 2 (tested 2.3.0) starts a private server for
// --standalone (`serve --stdio --port 0`), which listens on a local port: on
// macOS the bind is refused unless local ports are allowed (F54). Help,
// version, completions and `debug paths` start no server. A prompt word
// such as "--help" also counts; the command then fails with OpenCode's own
// error, as before.
func openCodeLocalPorts(argv []string) string {
	if openCodeDebugPaths(argv) {
		return ""
	}
	for _, a := range argv[1:] {
		if a == "--" {
			break
		}
		switch a {
		case "-h", "--help", "-v", "--version", "--completions":
			return ""
		}
	}
	return "OpenCode starts its own server inside the sandbox (--standalone)"
}

// openCodeDebugPaths: `opencode debug paths`, also after a leading
// --standalone. It rejects that flag and starts no server.
func openCodeDebugPaths(argv []string) bool {
	args := argv[1:]
	if len(args) > 0 && args[0] == "--standalone" {
		args = args[1:]
	}
	return len(args) > 1 && args[0] == "debug" && args[1] == "paths"
}

// setOpenCodeConfig merges cfg into the inline config (OPENCODE_CONFIG_CONTENT),
// which OpenCode merges over the user's config files: our values win, lists
// such as instructions are joined. A value from the user's own set_env is
// merged the same way (maps deep, lists joined); if it is not a JSON object
// it is replaced, with a warning.
func setOpenCodeConfig(p *Policy, cfg map[string]any) {
	cur := map[string]any{}
	if v := p.SetEnv["OPENCODE_CONFIG_CONTENT"]; v != "" {
		if err := json.Unmarshal([]byte(v), &cur); err != nil || cur == nil { // "null" decodes to nil, no error
			platform.Warn(os.Stderr, "set_env OPENCODE_CONFIG_CONTENT is not a JSON object, replaced")
			cur = map[string]any{}
		}
	}
	// Through JSON, so our values have the same types as the decoded ones.
	var add map[string]any
	b, _ := json.Marshal(cfg)
	_ = json.Unmarshal(b, &add)
	mergeJSON(cur, add)
	b, _ = json.Marshal(cur)
	p.SetEnv["OPENCODE_CONFIG_CONTENT"] = string(b)
}

// mergeJSON merges src into dst: objects deep, lists joined, else src wins.
func mergeJSON(dst, src map[string]any) {
	for k, v := range src {
		switch v := v.(type) {
		case map[string]any:
			if d, ok := dst[k].(map[string]any); ok {
				mergeJSON(d, v)
				continue
			}
		case []any:
			if d, ok := dst[k].([]any); ok {
				dst[k] = append(d, v...)
				continue
			}
		}
		dst[k] = v
	}
}

// openCodeNote is OpenCode's Instruct: the note goes into a file named by its
// content that the inline config lists under instructions. OpenCode has no
// flag for system prompt text.
// A failure only warns: the note is guidance, the sandbox blocks either way.
func openCodeNote(p *Policy, home string, argv []string, note string) []string {
	dir := openCodeNoteDir(home)
	sum := sha256.Sum256([]byte(note))
	path := filepath.Join(dir, "note-"+hex.EncodeToString(sum[:6])+".md")
	err := os.MkdirAll(dir, 0o700)
	if err == nil {
		err = writeAtomic(path, []byte(note))
	}
	if err != nil {
		platform.Warn(os.Stderr, "OpenCode runs without the sandbox note (blocks will look like errors): "+err.Error())
		return argv
	}
	// Only this run's note: the others name other projects' folders and hosts.
	p.ReadOnly = append(p.ReadOnly, path)
	pruneNotes(dir, path)
	setOpenCodeConfig(p, map[string]any{"instructions": []string{path}})
	return argv
}

// pruneNotes removes notes no run has written for a week (each run rewrites
// its own, so a running session's note is fresh).
func pruneNotes(dir, keep string) {
	old, _ := filepath.Glob(filepath.Join(dir, "note-*.md"))
	for _, f := range old {
		if fi, err := os.Lstat(f); err == nil && f != keep && time.Since(fi.ModTime()) > 7*24*time.Hour {
			_ = os.Remove(f)
		}
	}
}

// writeAtomic replaces path, never writing through a symlink planted there.
func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".note-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	// On disk before the rename: a crash then never leaves an empty file in
	// place of the old one (~/.claude.json holds the login).
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}
