package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rainan16/sandboxai/internal/backend"
	"github.com/rainan16/sandboxai/internal/platform"
	"github.com/rainan16/sandboxai/internal/policy"
)

func cmdDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	test := fs.Bool("test", false, "run escape tests")
	fixMCPFlag := fs.Bool("fix-mcp", false, "re-add MCP servers doctor can fix (mcp-remote wrappers) so they work inside; asks first")
	fixLeftoversFlag := fs.Bool("fix-leftovers", false, "Linux: remove empty read-only files a killed sandbox run left (asks first)")
	if code, stop := parseFlags(fs, args); stop {
		return code
	}
	if *fixLeftoversFlag {
		if *test || *fixMCPFlag {
			return fail(errors.New("--fix-leftovers, --fix-mcp and --test: run them one at a time"))
		}
		if os.Getenv("SANDBOX_RUNTIME") != "" {
			return fail(errors.New("--fix-leftovers changes host files: run it outside the sandbox"))
		}
		if platform.Detect().OS != "linux" {
			fmt.Println("no leftover files: only Linux runs leave them")
			return 0
		}
		return fixLeftovers(os.Stdin, os.Stdout, platform.IsTerminal(os.Stdin), backend.MountPoints)
	}
	if *fixMCPFlag {
		if *test {
			return fail(errors.New("--fix-mcp and --test: run them one at a time"))
		}
		if os.Getenv("SANDBOX_RUNTIME") != "" {
			return fail(errors.New("--fix-mcp changes your host Claude config: run it outside the sandbox"))
		}
		return fixMCP(os.Stdin, os.Stdout, platform.IsTerminal(os.Stdin))
	}
	p := platform.Detect()
	fmt.Printf("sandboxai %s  %s/%s\n\n", version, p.OS, p.Arch)
	// srt sets SANDBOX_RUNTIME inside. Doctor checks the host: inside, its
	// config and agent settings are hidden on purpose and every check would
	// report that as a problem.
	if os.Getenv("SANDBOX_RUNTIME") != "" {
		fmt.Println("running inside a sandbox: doctor checks the host, run it there")
		fmt.Println("(sandbox defaults and options: `sandboxai help`)")
		return 0
	}

	fmt.Println("requirements")
	failed := 0
	for _, r := range backend.Requirements(p) {
		switch {
		case r.OK:
			detail := r.Have
			if r.Want != "" && r.Want != r.Have {
				detail += "  (need " + r.Want + ")"
			}
			doctorLine("ok", r.Name, detail)
		default:
			failed++
			doctorLine("FAIL", r.Name, r.Problem)
		}
	}

	fmt.Println("\nagent: Claude Code")
	// Read once: the claude, opencode and linked-config checks need the
	// saved allowances too, and say "not checked" without them.
	cfgPath, cfg, cfgErr := policy.LoadUserConfig()
	claudeBin, claudeErr := hostClaude(cfg.AllowWrite, cfgErr)
	if claudeErr != nil && !errors.Is(claudeErr, exec.ErrNotFound) {
		doctorLine("warn", "claude", claudeErr.Error())
	} else if out, err := exec.Command(claudeBin, "--version").Output(); claudeErr == nil && err == nil {
		v, _, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
		if platform.VersionLess(v, policy.ClaudeTestedVersion) {
			doctorLine("warn", "claude", fmt.Sprintf("%s (tested with >= %s; the preset may not work, update Claude Code)", v, policy.ClaudeTestedVersion))
		} else {
			doctorLine("ok", "claude", v)
		}
		warnClaudeTUI()
		warnClaudeModel(claudeBin)
	} else {
		doctorLine("warn", "claude", "not found in PATH (needed for `sandboxai run` without a command)")
	}
	for _, n := range claudeAuth(time.Now(), true) {
		status := "info"
		if n.warn {
			status = "warn"
		}
		doctorLine(status, "auth", n.text)
	}
	warnClaudeSettingsSecrets()
	doctorMCP()
	doctorOpenCode(cfg, cfgErr)
	self, _ := os.Executable()
	if notes := herdrDoctor(context.Background(), os.Getenv, self, exec.LookPath, backend.NewSession); notes != nil {
		fmt.Println("\nmultiplexer: herdr")
		for _, n := range notes {
			doctorLine(n.status, "herdr", n.detail)
		}
	}

	fmt.Println("\nconfig")
	if cfgErr != nil {
		// `run` stops on this too.
		failed++
		doctorLine("FAIL", "allow", cfgErr.Error())
	} else {
		doctorLine("info", "allow", fmt.Sprintf("%d saved entries in %s (`sandboxai allow`)", cfg.Len(), cfgPath))
		if cfg.Strict {
			doctorLine("info", "strict", "on: "+strictSummary(cfg.AllowWebSearch))
		} else {
			doctorLine("info", "strict", "off (`sandboxai strict on`: web content only from allowed hosts)")
		}
		linuxPorts := "saved local ports are not supported on Linux (runs are refused; `sandboxai allow rm local-ports`)"
		switch {
		case p.OS == "linux" && policy.LocalPortsOn(cfg.AllowLocalPorts, cfg.Strict):
			failed++
			doctorLine("FAIL", "ports", linuxPorts)
		case p.OS == "linux" && cfg.AllowLocalPorts:
			doctorLine("warn", "ports", "strict mode keeps them off now; "+linuxPorts)
		case policy.LocalPortsOn(cfg.AllowLocalPorts, cfg.Strict):
			doctorLine("warn", "ports", "local ports allowed in every run: the agent can reach any localhost service (`sandboxai allow rm local-ports`)")
		case cfg.AllowLocalPorts:
			doctorLine("info", "ports", "local ports allowed but off in strict mode")
		}
	}
	doctorHome()
	doctorLinkedConfig(cfg, cfgErr)
	if p.OS == "linux" {
		fmt.Println("\nfiles")
		doctorLeftovers()
	}

	if failed > 0 {
		fmt.Println("\n" + platform.Red(os.Stdout, fmt.Sprintf("not ready: %d problem(s); sandboxai refuses to run until fixed", failed)))
		return 1
	}
	if *test {
		return escapeTests(p)
	}
	fmt.Println("\nready. next: `sandboxai run` (starts Claude Code), `sandboxai doctor --test` (escape tests)")
	return 0
}

// doctorOpenCode reports the opencode preset, only when OpenCode is installed.
func doctorOpenCode(cfg policy.Config, cfgErr error) {
	bin, err := exec.LookPath("opencode")
	if err != nil {
		return
	}
	fmt.Println("\nagent: opencode")
	// The same check as a run from this folder with the saved allowances.
	home, _ := os.UserHomeDir()
	cwd, _ := os.Getwd()
	if cfgErr != nil {
		// Without the saved write allowances the check below could pass a
		// binary in a saved writable folder (the config section has the FAIL).
		doctorLine("warn", "opencode", "not checked: saved allowances unreadable (see config below)")
		return
	}
	saved := cfg.AllowWrite
	hostBin, ok := policy.HostRunnable(bin, policy.SandboxWritable(cwd, saved, home))
	if !ok {
		doctorLine("warn", "opencode", bin+" is in a folder a sandbox can write (here, a saved write allowance, srt's /tmp/claude or the preset's dir): not run on the host")
		return
	}
	out, err := policy.HostOpenCode(hostBin, "--version")
	v := openCodeVersion.FindString(string(out))
	switch {
	case err != nil || v == "":
		doctorLine("warn", "opencode", fmt.Sprintf("version unknown (%q); the preset needs OpenCode >= %s", strings.TrimSpace(string(out)), policy.OpenCodeTestedVersion))
	case platform.VersionLess(v, policy.OpenCodeTestedVersion):
		doctorLine("warn", "opencode", fmt.Sprintf("%s (tested with >= %s; the preset needs OpenCode 2, update OpenCode)", v, policy.OpenCodeTestedVersion))
	default:
		doctorLine("ok", "opencode", v)
	}
	doctorLine("info", "auth", "anthropic, openai: host env or `opencode auth login`")
	doctorLine("", "", "GitHub Copilot: its login (github.com accounts)")
	doctorLine("", "", "not routed: other providers, other OAuth logins")
	doctorLine("info", "sessions", "the sandbox keeps its own in "+policy.OpenCodeDir("~"))
	warnOpenCodeConfigSecrets()
}

var openCodeVersion = regexp.MustCompile(`\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?`)

// warnOpenCodeConfigSecrets flags secrets in the OpenCode config files. The
// opencode preset grants the config dir read access (agents, plugins,
// commands), so a key written there is readable by the sandboxed agent.
// Checks the JSON(C) files in the config dir, not agents, commands or plugins.
func warnOpenCodeConfigSecrets() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	dir := policy.OpenCodeHostDirs(home).Config
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	more, _ := filepath.Glob(filepath.Join(dir, "*.jsonc"))
	for _, path := range append(files, more...) {
		if filepath.Base(path) == "service.json" {
			continue // the service password: hidden inside by the preset
		}
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		found, err := openCodeSecrets(b)
		if err != nil {
			doctorLine("warn", "config", fmt.Sprintf("%s could not be checked for keys (%v); it is readable by the sandboxed agent", path, err))
			continue
		}
		if len(found) > 0 {
			doctorLine("warn", "config", fmt.Sprintf("%s has %s: readable by the sandboxed agent; use `opencode auth login`, env vars on the host or {env:VAR} instead",
				path, strings.Join(found, ", ")))
		}
	}
}

// openCodeSecretKeys are config keys whose values are usually secrets;
// openCodeSecretMaps hold name/value pairs (MCP headers and environment),
// where only secret-looking names count (NODE_ENV does not, API_TOKEN does).
var (
	openCodeSecretKeys = []string{"apikey", "api_key", "token", "authorization", "clientsecret", "client_secret", "secret", "password"}
	openCodeSecretMaps = []string{"headers", "environment"}
)

// openCodeSecrets returns the secret-holding keys in a JSONC config that
// carry a literal value: not empty and not an OpenCode reference
// ({env:VAR}, {file:PATH}), which keeps the secret out of the file.
func openCodeSecrets(b []byte) ([]string, error) {
	var v any
	if err := json.Unmarshal(jsoncToJSON(b), &v); err != nil {
		return nil, err
	}
	var found []string
	var literal func(v any) bool
	literal = func(v any) bool {
		switch v := v.(type) {
		case string:
			return v != "" && !strings.HasPrefix(v, "{env:") && !strings.HasPrefix(v, "{file:")
		case map[string]any:
			for _, x := range v {
				if literal(x) {
					return true
				}
			}
		case []any:
			return slices.ContainsFunc(v, literal)
		}
		return false
	}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				hit := slices.Contains(openCodeSecretKeys, strings.ToLower(k)) && literal(x)
				if m, ok := x.(map[string]any); ok && slices.Contains(openCodeSecretMaps, strings.ToLower(k)) {
					for name, val := range m {
						hit = hit || policy.SecretName(name) && literal(val)
					}
				}
				if hit {
					if !slices.Contains(found, k) {
						found = append(found, k)
					}
					continue
				}
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(v)
	slices.Sort(found)
	return found, nil
}

// jsoncToJSON drops JSONC comments, then trailing commas, outside strings.
func jsoncToJSON(b []byte) []byte {
	// pass calls drop(i) for each byte outside strings; it returns how many
	// bytes to drop from there.
	pass := func(b []byte, drop func(i int) int) []byte {
		var out []byte
		inStr := false
		for i := 0; i < len(b); i++ {
			c := b[i]
			if inStr {
				out = append(out, c)
				if c == '\\' && i+1 < len(b) {
					i++
					out = append(out, b[i])
				} else if c == '"' {
					inStr = false
				}
				continue
			}
			if n := drop(i); n > 0 {
				i += n - 1
				continue
			}
			inStr = c == '"'
			out = append(out, c)
		}
		return out
	}
	b = pass(b, func(i int) int {
		switch {
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '/':
			if n := bytes.IndexByte(b[i:], '\n'); n >= 0 {
				return n
			}
			return len(b) - i
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '*':
			if n := bytes.Index(b[i+2:], []byte("*/")); n >= 0 {
				return n + 4
			}
			return len(b) - i
		}
		return 0
	})
	return pass(b, func(i int) int {
		if b[i] != ',' {
			return 0
		}
		rest := bytes.TrimLeft(b[i+1:], " \t\r\n")
		if len(rest) > 0 && (rest[0] == '}' || rest[0] == ']') {
			return 1
		}
		return 0
	})
}

// doctorHome reports a HOME other than the account's own (a test, a
// launcher): both stay hidden, so tools installed under the account home
// cannot start inside, and saved allowances come from $HOME.
func doctorHome() {
	acct := policy.AccountHome()
	if acct == "" {
		return
	}
	if home, err := os.UserHomeDir(); err != nil || home == "" {
		doctorLine("info", "home", fmt.Sprintf("HOME is unset; your account home %s stays hidden inside", acct))
	} else {
		doctorLine("info", "home", fmt.Sprintf("HOME=%s is not your account home %s: both hidden inside; saved allowances and agent state follow HOME", home, acct))
	}
	if dir := pathUnder(acct, os.Getenv("PATH")); dir != "" {
		doctorLine("warn", "home", fmt.Sprintf("PATH has %s (account home): tools there fail inside with \"Operation not permitted\" (an agent preset's own binary still starts); run with your real HOME", dir))
	}
}

// pathUnder returns the first absolute PATH entry inside dir, or "".
func pathUnder(dir, pathEnv string) string {
	for _, p := range filepath.SplitList(pathEnv) {
		if filepath.IsAbs(p) && policy.Within(p, dir) {
			return p
		}
	}
	return ""
}

// doctorLinkedConfig: the G27 check for a claude run from this folder with
// the saved allowances (not the preset's other side effects, not flags).
func doctorLinkedConfig(cfg policy.Config, cfgErr error) {
	wd, err := os.Getwd()
	if err != nil {
		return
	}
	pol := policy.Default(wd)
	if cfgErr != nil {
		// Without the saved allowances the check could miss a link in a
		// saved writable folder (the config section has the FAIL).
		doctorLine("warn", "linked config", "not checked: saved allowances unreadable (see config above)")
		return
	}
	cfg.Apply(&pol)
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dir, protected := policy.ClaudeConfigProtected(home)
		pol.ReadWrite = append(pol.ReadWrite, dir)
		pol.DenyWrite = append(pol.DenyWrite, protected...)
	}
	if links := pol.LinkedConfig(); len(links) > 0 {
		doctorLine("warn", "linked config", "writable inside, loaded by your agent outside the sandbox: "+
			strings.Join(describeLinks(wd, links), ", ")+" (copy the folder instead of linking it)")
	}
}

func doctorLine(status, name, detail string) {
	line := fmt.Sprintf("  %-5s %-13s %s", status, name, detail)
	switch status {
	case "warn":
		line = platform.Yellow(os.Stdout, line)
	case "FAIL":
		line = platform.Red(os.Stdout, line)
	}
	fmt.Println(line)
}

// doctorMCP names the MCP servers the claude preset keeps on the host and,
// for an mcp-remote wrapper, the commands that make it work inside (G16).
func doctorMCP() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	for _, s := range policy.ClaudeMCPHostOnly(home) {
		where := "user scope"
		if s.Scope != "" {
			where = "project " + s.Scope
		}
		status, detail := "info", fmt.Sprintf("%q (%s) stays on the host: its env, headers or args may hold secrets", s.Name, where)
		if s.Inside {
			detail = fmt.Sprintf("%q (%s) is copied in but cannot authenticate there: its header variables are not set inside", s.Name, where)
		}
		if len(s.Fix) > 0 {
			status, detail = "warn", detail+"; it only wraps a remote server (mcp-remote), which works inside with the token kept on the host after:"
		}
		doctorLine(status, "mcp", detail)
		if len(s.Fix) > 0 {
			fmt.Println("                      `sandboxai doctor --fix-mcp` does it for you (asks first, backs up, checks, rolls back), or by hand:")
		}
		for _, c := range s.Fix {
			fmt.Println("                      " + c)
		}
		for _, n := range s.Notes {
			fmt.Println("                      note: " + n)
		}
	}
}

// warnClaudeSettingsSecrets flags secrets stored in ~/.claude/settings*.json.
// The claude preset grants ~/.claude read access so Claude Code can read its own
// config (model, permissions, hooks); settings.json is therefore readable by the
// sandboxed agent. That is fine for config but not for secrets: an `env` block or
// an `apiKeyHelper` there is exposed inside the sandbox. Keep secrets on the host
// (ADR 0005), not in settings.
func warnClaudeSettingsSecrets() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	for _, name := range []string{"settings.json", "settings.local.json"} {
		path := filepath.Join(home, ".claude", name)
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var s struct {
			Env          map[string]json.RawMessage `json:"env"`
			APIKeyHelper string                     `json:"apiKeyHelper"`
		}
		if json.Unmarshal(b, &s) != nil {
			continue
		}
		var found []string
		if len(s.Env) > 0 {
			found = append(found, fmt.Sprintf("env (%d var(s))", len(s.Env)))
		}
		if s.APIKeyHelper != "" {
			found = append(found, "apiKeyHelper")
		}
		if len(found) > 0 {
			doctorLine("warn", "settings", fmt.Sprintf("~/.claude/%s has %s: readable by the sandboxed agent; keep secrets on the host, not in settings",
				name, strings.Join(found, ", ")))
		}
	}
}

// warnClaudeTUI: without a host choice of renderer Claude Code decides by a
// rollout flag it cannot check inside (nonessential traffic is off), so it
// offers fullscreen in every sandboxed session; answering yes there needs a
// settings write (read-only inside) and a restart, and the session breaks
// (gaps F14).
func warnClaudeTUI() {
	if _, ok := os.LookupEnv("CLAUDE_CODE_NO_FLICKER"); ok {
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	// User, project (this folder) and managed (admin) settings, incl. the
	// managed drop-in folder: Linux/WSL, macOS. No user-level
	// settings.local.json: that name is read in projects only.
	paths := []string{filepath.Join(home, ".claude", "settings.json"),
		filepath.Join(".claude", "settings.json"), filepath.Join(".claude", "settings.local.json")}
	for _, d := range []string{"/etc/claude-code", "/Library/Application Support/ClaudeCode"} {
		paths = append(paths, filepath.Join(d, "managed-settings.json"))
		more, _ := filepath.Glob(filepath.Join(d, "managed-settings.d", "*.json"))
		paths = append(paths, more...)
	}
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var s map[string]json.RawMessage
		if json.Unmarshal(b, &s) == nil && s["tui"] != nil && string(s["tui"]) != "null" {
			return
		}
	}
	doctorLine("warn", "tui", "no renderer chosen on the host: Claude Code offers fullscreen inside, and \"Yes\" there breaks the session; "+
		"choose on the host: `\"tui\": \"fullscreen\"` in ~/.claude/settings.json (or answer \"Not now\" inside)")
}

// warnClaudeModel: inside, Claude talks to our proxy (ANTHROPIC_BASE_URL), so
// it only knows the models built into its version; on the host the account
// tells it about newer ones. A newer model set on the host gets "Model ... isn't
// recognized" inside and a 200k window (1M models compact early). Claude's
// bundle (native binary or npm cli.js) holds every model ID it knows.
func warnClaudeModel(bin string) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	// Precedence low to high: user, project, project local.
	var model string
	for _, path := range []string{filepath.Join(home, ".claude", "settings.json"),
		filepath.Join(".claude", "settings.json"), filepath.Join(".claude", "settings.local.json")} {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var s struct {
			Model string `json:"model"`
		}
		if json.Unmarshal(b, &s) == nil && s.Model != "" {
			model = s.Model
		}
	}
	id := claudeModelID(model)
	if id == "" {
		return
	}
	bin, err = filepath.EvalSymlinks(bin)
	if err != nil {
		return
	}
	known, err := fileContains(bin, id, "claude-opus-")
	// No model IDs at all: a wrapper script, not the bundle; nothing to judge.
	if err != nil || !known["claude-opus-"] || known[id] {
		return
	}
	doctorLine("warn", "model", id+" needs a newer Claude Code")
	prefix := "update: "
	for _, c := range claudeUpdateCommands(bin) {
		doctorLine("", "", prefix+c)
		prefix = "        "
	}
}

// claudeUpdateCommands names the update for the install the binary comes from.
// Homebrew's claude-code cask lags behind releases; claude-code@latest follows them.
func claudeUpdateCommands(bin string) []string {
	switch p := filepath.ToSlash(bin); {
	case strings.Contains(p, "/Caskroom/claude-code@latest/"):
		return []string{"brew upgrade --cask claude-code@latest"}
	case strings.Contains(p, "/Caskroom/claude-code/"):
		return []string{"brew uninstall --cask claude-code", "brew install --cask claude-code@latest"}
	case strings.Contains(p, "/node_modules/"):
		return []string{"npm install -g @anthropic-ai/claude-code@latest"}
	default:
		return []string{"claude update"}
	}
}

// claudeModelID returns the full model ID to look up, or "" for aliases
// (opus, fable, best) and custom IDs, which Claude resolves itself.
func claudeModelID(model string) string {
	id := strings.ToLower(strings.TrimSpace(model))
	id = strings.TrimSuffix(id, "[1m]")
	if !strings.HasPrefix(id, "claude-") {
		return ""
	}
	return id
}

// fileContains reports which needles occur in the file, reading it in chunks
// (Claude's native binary is ~200 MB).
func fileContains(path string, needles ...string) (map[string]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	overlap := 0
	for _, n := range needles {
		overlap = max(overlap, len(n)-1)
	}
	found := map[string]bool{}
	buf := make([]byte, overlap+1<<20)
	keep := 0
	for {
		n, err := io.ReadFull(f, buf[keep:])
		chunk := buf[:keep+n]
		for _, s := range needles {
			if !found[s] && bytes.Contains(chunk, []byte(s)) {
				found[s] = true
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return found, nil
		}
		if err != nil {
			return nil, err
		}
		keep = min(overlap, len(chunk))
		copy(buf, chunk[len(chunk)-keep:])
	}
}

// hostClaude is the claude binary a run starts: found on PATH, for a version
// manager shim the tool it names (gaps F59). readWrite are the saved write
// grants (sandbox-writable, so a shim or manager there is not run); with
// cfgErr set they are unknown, and a shim is not asked. An error other than
// exec.ErrNotFound means it was not checked or a run cannot start it.
func hostClaude(readWrite []string, cfgErr error) (string, error) {
	bin, err := exec.LookPath("claude")
	if err != nil {
		return "", err
	}
	if m := policy.ShimManager(bin); m != "" && cfgErr != nil {
		return "", fmt.Errorf("not checked: %s is a %s shim, and the saved allowances are unreadable (see config below)", bin, m)
	}
	home, _ := os.UserHomeDir()
	wd, _ := os.Getwd()
	tool, err := policy.ShimTool(bin, "claude", home, policy.SandboxWritable(wd, readWrite, home))
	if policy.IsShim(err) {
		return "", fmt.Errorf("%v: a run cannot start it", err)
	}
	return cmp.Or(tool, bin), nil
}
