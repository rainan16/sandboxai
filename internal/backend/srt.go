package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/rainan16/sandboxai/internal/platform"
	"github.com/rainan16/sandboxai/internal/policy"
)

// SrtVersion is the only srt release we run. srt is a beta; a new release can
// change the sandbox, so we pin it and refuse anything else.
const SrtVersion = "0.0.83"

// srt: the backend on macOS, Linux and WSL2. Runs the command under
// Anthropic's sandbox-runtime (`srt`), which builds the sandbox (Seatbelt on
// macOS; bubblewrap, a network namespace and seccomp on Linux) and its own
// filtering proxy. SandboxAI adds what srt lacks:
//   - a scrubbed environment (srt inherits the host env, gap W1)
//   - a generated settings file from flags and policy (W4)
//   - our key-injection proxy as srt's parentProxy (W2)
//   - a preflight that refuses to run if anything is missing (W7)
type srt struct {
	linux bool // bubblewrap instead of Seatbelt
	// seccompHelper (Linux): srt's apply-seccomp, pinned in its settings.
	seccompHelper string
}

func (srt) Name() string { return "srt" }

// Check is the preflight: every requirement for this host is met.
func (srt) Check(p platform.Info) error {
	var missing []string
	for _, r := range srtRequirements(p) {
		if !r.OK {
			missing = append(missing, r.Problem)
		}
	}
	if len(missing) > 0 {
		return errors.New(strings.Join(missing, "; "))
	}
	return nil
}

func srtRequirements(p platform.Info) []Requirement {
	srtFix := "npm i -g " + srtPackage + "@" + SrtVersion
	srtReq := Requirement{Name: "srt", Want: SrtVersion}
	if v, err := toolVersion("srt"); err != nil {
		srtReq.Problem = "srt not found (" + srtFix + ")"
	} else if srtReq.Have = v; v != SrtVersion {
		srtReq.Problem = fmt.Sprintf("srt %s found, need %s (%s)", v, SrtVersion, srtFix)
	} else {
		srtReq.OK = true
	}

	install := func(brew, apt string) string {
		if p.OS == "darwin" {
			return "brew install " + brew
		}
		return "apt install " + apt + ", or your distribution's package"
	}
	nodeFix := "brew install node"
	if p.OS == "linux" {
		// Distribution packages are often older than 22.12.
		nodeFix = "from nodesource.com or nvm; distribution packages are often older"
	}
	node := Requirement{Name: "node", Want: ">= 22.12"}
	if v, err := toolVersion("node"); err != nil {
		node.Problem = "node not found (need >= 22.12; " + nodeFix + ")"
	} else if node.Have = v; platform.VersionLess(v, "22.12") {
		node.Problem = "node " + v + " found, need >= 22.12"
	} else {
		node.OK = true
	}

	rg := Requirement{Name: "ripgrep"}
	if v, err := toolVersion("rg"); err != nil {
		rg.Problem = "ripgrep not found (" + install("ripgrep", "ripgrep") + ")"
	} else {
		rg.Have, rg.OK = v, true
	}

	if p.OS == "linux" {
		return append(linuxRequirements(p, srtReq.OK), srtReq, node, rg)
	}
	sbx := Requirement{Name: "sandbox-exec"}
	if path, err := exec.LookPath("sandbox-exec"); err == nil {
		sbx.Have, sbx.OK = path, true
	} else {
		sbx.Problem = "sandbox-exec not found"
	}
	return []Requirement{sbx, srtReq, node, rg}
}

// linuxRequirements: what srt needs on Linux beyond Node: a real Linux
// kernel (not WSL1), bubblewrap with working user namespaces, socat for the
// proxy bridge, and a CPU srt ships seccomp filters for. haveSrt: the
// namespace probe runs srt's seccomp helper, so it needs srt first.
func linuxRequirements(p platform.Info, haveSrt bool) []Requirement {
	kernel := Requirement{Name: "kernel", Have: "linux", OK: true}
	switch p.WSL {
	case 1:
		// ADR 0004: WSL1 has no namespaces or seccomp; never run there.
		kernel = Requirement{Name: "kernel", Have: "WSL1", Problem: "WSL1 cannot sandbox: convert the distro to WSL2 (in Windows: wsl --set-version <distro> 2)"}
	case 2:
		kernel.Have = "WSL2"
	}

	// srt blocks Unix sockets and new namespaces with seccomp filters it
	// ships for these two only; without them it warns and runs weaker.
	arch := Requirement{Name: "arch", Have: p.Arch, Want: "amd64 or arm64"}
	if p.Arch == "amd64" || p.Arch == "arm64" {
		arch.OK = true
	} else {
		arch.Problem = "srt has seccomp filters for amd64 and arm64 only, found " + p.Arch
	}

	bwrap := Requirement{Name: "bubblewrap", Want: ">= 0.5"}
	if v, err := toolVersion("bwrap"); err != nil {
		bwrap.Problem = "bubblewrap not found (apt, pacman -S or dnf install bubblewrap)"
	} else if bwrap.Have = v; platform.VersionLess(v, "0.5") {
		bwrap.Problem = "bubblewrap " + v + " found, need >= 0.5"
	} else {
		bwrap.OK = true
	}

	userns := Requirement{Name: "namespaces", Have: "user namespaces work"}
	switch {
	case !bwrap.OK:
		userns = Requirement{Name: "namespaces", Problem: "not checked (needs bubblewrap)"}
	case !haveSrt:
		userns = Requirement{Name: "namespaces", Problem: "not checked (needs srt)"}
	case !arch.OK:
		userns = Requirement{Name: "namespaces", Problem: "not checked (needs a supported arch)"}
	default:
		if msg := userNamespaces(); msg != "" {
			userns = Requirement{Name: "namespaces", Problem: msg}
		} else {
			userns.OK = true
		}
	}

	socat := Requirement{Name: "socat"}
	if v, err := toolVersion("socat", "-V"); err != nil {
		socat.Problem = "socat not found (apt, pacman -S or dnf install socat)"
	} else {
		socat.Have, socat.OK = v, true
	}
	return []Requirement{kernel, arch, bwrap, userns, socat, whichRequirement(exec.LookPath)}
}

// whichRequirement: srt finds rg, bwrap and socat by running `which`
// (utils/which.js), not by searching PATH itself. Without it (minimal Arch
// and Fedora images ship none) srt reports all three missing while they
// are installed (P10, found in the distro containers).
func whichRequirement(lookPath func(string) (string, error)) Requirement {
	r := Requirement{Name: "which"}
	if path, err := lookPath("which"); err != nil {
		r.Problem = "`which` not found: srt looks up rg, bubblewrap and socat with it and reports them missing (install it: pacman -S which, dnf install which)"
	} else {
		r.Have, r.OK = path, true
	}
	return r
}

// userNamespaces tries what srt does: bubblewrap in new user, mount, PID
// and network namespaces with its own /proc, and srt's seccomp helper,
// which makes a nested user namespace. Empty if both work, else the problem
// and its fix. Once per process: Check runs before every run and every
// escape test probe.
var userNamespaces = sync.OnceValue(func() string {
	problem := ""
	out, err := exec.Command("bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
		"--unshare-user", "--unshare-pid", "--unshare-net", "--die-with-parent", "true").CombinedOutput()
	if err != nil {
		problem = "bubblewrap cannot create namespaces: " + strings.TrimSpace(string(out))
	} else if helper, err := seccompHelper(); err != nil {
		return err.Error() + ": without it srt runs with no Unix-socket filter (reinstall: npm i -g " + srtPackage + "@" + SrtVersion + ")"
	} else {
		// As srt runs it: bwrap starts a shell, the shell starts the helper
		// with nested user namespaces refused (srt's default).
		out, err := exec.Command("bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
			"--unshare-user", "--unshare-pid", "--unshare-net", "--die-with-parent",
			"sh", "-c", `SRT_ALLOW_NESTED_USERNS=0 exec "$0" true`, helper).CombinedOutput()
		if err != nil {
			problem = "srt's seccomp helper cannot create namespaces inside bubblewrap: " + strings.TrimSpace(string(out))
		}
	}
	if problem == "" {
		return ""
	}
	return namespaceFix(problem, appArmorRestricts(), bwrapProfileActive())
})

// toolVersion runs `name --version` (or the given flags) and returns the
// first version-like word.
func toolVersion(name string, flags ...string) (string, error) {
	if len(flags) == 0 {
		flags = []string{"--version"}
	}
	out, err := exec.Command(name, flags...).Output()
	if err != nil {
		return "", err
	}
	for _, f := range strings.Fields(string(out)) {
		f = strings.TrimPrefix(f, "v")
		if f != "" && f[0] >= '0' && f[0] <= '9' {
			return f, nil
		}
	}
	return "", fmt.Errorf("%s: no version in %q", name, out)
}

// srtSettings is the part of the srt settings file we generate.
type srtSettings struct {
	Network    srtNetwork    `json:"network"`
	Filesystem srtFilesystem `json:"filesystem"`
	// AllowPty lets the command switch its terminal to raw mode (ioctl on
	// /dev/ttys*). Without it a TUI like Claude Code cannot read cursor keys.
	AllowPty bool `json:"allowPty"`
	// Seccomp (Linux): the apply-seccomp binary srt runs, pinned to the one
	// in the srt package sandboxai checked (userns.go).
	Seccomp *srtSeccomp `json:"seccomp,omitempty"`
}

type srtSeccomp struct {
	ApplyPath string `json:"applyPath"`
}

type srtNetwork struct {
	AllowedDomains []string        `json:"allowedDomains"`
	DeniedDomains  []string        `json:"deniedDomains"`
	ParentProxy    *srtParentProxy `json:"parentProxy,omitempty"`
	// AllowUnixSockets (macOS): dirs where the sandbox may bind and connect
	// Unix sockets. Linux ignores it: seccomp blocks all Unix sockets.
	AllowUnixSockets []string `json:"allowUnixSockets,omitempty"`
	// AllowLocalBinding (macOS): bind and accept on any local port and
	// connect to localhost on any port.
	AllowLocalBinding bool `json:"allowLocalBinding,omitempty"`
}

type srtParentProxy struct {
	HTTP  string `json:"http"`
	HTTPS string `json:"https"`
}

type srtFilesystem struct {
	DenyRead   []string `json:"denyRead"`
	AllowRead  []string `json:"allowRead,omitempty"`
	AllowWrite []string `json:"allowWrite"`
	DenyWrite  []string `json:"denyWrite"`
}

// settings translates the policy. runtime is the per-run socket dir
// (empty: no Unix sockets). extraDeny hides our own temp dir.
func (b srt) settings(s *Session, runtime string, extraDeny ...string) srtSettings {
	pol := s.Policy
	deny := append(pol.ReadDeny(), extraDeny...)
	// Reads: hide whole regions (home), then re-open only what is granted.
	// srt keeps a deny that is more specific than an allowRead (e.g. **/.env);
	// a grant of the denied path itself opens it (Policy.OpenedDenies).
	allowRead := append([]string{pol.Workdir}, pol.ReadOnly...)
	allowRead = append(allowRead, pol.ReadWrite...)
	set := srtSettings{
		Network: srtNetwork{
			AllowedDomains:    policy.SrtDomains(pol.Network.AllowDomains),
			DeniedDomains:     []string{},
			AllowLocalBinding: pol.LocalPorts(),
		},
		Filesystem: srtFilesystem{
			DenyRead:   append(append([]string{}, pol.HideRead...), deny...),
			AllowRead:  allowRead,
			AllowWrite: append([]string{pol.Workdir}, pol.ReadWrite...),
			DenyWrite:  slices.Concat(pol.WriteDeny(), extraDeny, pol.DenyWrite),
		},
		AllowPty: true,
	}
	if runtime != "" {
		set.Filesystem.AllowWrite = append(set.Filesystem.AllowWrite, runtime)
		set.Filesystem.AllowRead = append(set.Filesystem.AllowRead, runtime)
		if !b.linux {
			set.Network.AllowUnixSockets = []string{runtime}
		}
	}
	if b.seccompHelper != "" {
		// srt runs the helper inside bubblewrap: it must stay readable when
		// it lives in a hidden region (npm under nvm installs into home).
		set.Seccomp = &srtSeccomp{ApplyPath: b.seccompHelper}
		set.Filesystem.AllowRead = append(set.Filesystem.AllowRead, b.seccompHelper)
	}
	if s.ProxyURL != "" {
		// srt checks its allow list first, then sends everything to our proxy,
		// which checks again and adds real keys on route hosts.
		for _, r := range pol.Network.Routes {
			// Routes are plain http on port 80 (G5: no other port).
			set.Network.AllowedDomains = append(set.Network.AllowedDomains, policy.RouteHost(r.Name)+":80")
		}
		// The token in the URL keeps other local processes (a sandbox with
		// local ports allowed) off our proxy; srt sends it as
		// Proxy-Authorization.
		set.Network.ParentProxy = &srtParentProxy{HTTP: s.ProxyURL, HTTPS: s.ProxyURL}
	}
	return set
}

// unsupported: policy options srt cannot enforce here (ADR 0004: an error,
// not a no-op).
func (b srt) unsupported(s *Session) error {
	if b.linux && s.Policy.LocalPorts() {
		// Linux srt runs the command in its own network namespace and ignores
		// allowLocalBinding: the host could not open a dev server (gap P6).
		return errors.New("local ports are not supported on Linux yet: run without --allow-local-ports (or `sandboxai allow rm local-ports`)")
	}
	return nil
}

func (b srt) Plan(s *Session) (string, error) {
	js, err := b.Settings(s)
	if err != nil {
		return "", err
	}
	git := ""
	if len(s.GitConfig) > 0 {
		git = "\nGIT_CONFIG_GLOBAL: per-run file with the host's git user.name and user.email only, and its global ignore patterns"
	}
	return "srt --settings <temp file, 0600> -- " + strings.Join(s.Argv, " ") +
		"\nTMPDIR, XDG_RUNTIME_DIR: private per-run dirs, removed on exit" + git +
		"\nenv: " + strings.Join(sandboxEnv(s), " ") +
		"\n\nsrt settings:\n" + string(js), nil
}

func (b srt) Settings(s *Session) ([]byte, error) {
	if err := b.unsupported(s); err != nil {
		return nil, err
	}
	if s.ProxyURL != "" {
		shown, err := maskPassword(s.ProxyURL)
		if err != nil {
			return nil, err
		}
		sc := *s
		sc.ProxyURL = shown
		s = &sc
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep <per-run token> readable
	enc.SetIndent("", "  ")
	if err := enc.Encode(b.settings(s, "<per-run runtime dir>")); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// maskPassword replaces the password in a proxy URL with a readable
// placeholder (not URL-escaped, so the exported settings stay legible).
func maskPassword(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("proxy URL: %w", err)
	}
	if _, ok := u.User.Password(); !ok {
		return raw, nil
	}
	return u.Scheme + "://" + u.User.Username() + ":<per-run token>@" + u.Host, nil
}

func (b srt) Run(ctx context.Context, s *Session) (int, error) {
	if err := b.unsupported(s); err != nil {
		return 1, err
	}
	// One private temp dir per run, outside the workdir: settings/ is hidden
	// from the sandbox, tmp/ is the sandbox's own writable TMPDIR.
	root, err := os.MkdirTemp("", "sandboxai-srt-")
	if err != nil {
		return 1, err
	}
	defer os.RemoveAll(root)
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	dir, tmp := filepath.Join(root, "settings"), filepath.Join(root, "tmp")
	for _, d := range []string{dir, tmp} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return 1, err
		}
	}
	// srt sets TMPDIR=/tmp/claude, which it allows but never creates, so
	// shells and tools fail on temp files. CLAUDE_CODE_TMPDIR moves it here;
	// Claude Code also keeps its per-command scratch dir under it (gap F15).
	// XDG_RUNTIME_DIR: per-run socket dir (gap F17). Processes inside this run
	// can talk over Unix sockets there (e.g. Claude Code sessions messaging
	// each other), but never with host sessions in the shared /tmp dirs.
	// Under /tmp because socket paths are limited to 104 bytes on macOS.
	// On Linux seccomp blocks Unix sockets, so it is just a private dir.
	runtime, err := os.MkdirTemp("/tmp", "sandboxai-run-")
	if err != nil {
		return 1, err
	}
	defer os.RemoveAll(runtime)
	if real, err := filepath.EvalSymlinks(runtime); err == nil {
		runtime = real
	}
	sc := *s
	sc.Policy.ReadWrite = append(slices.Clone(s.Policy.ReadWrite), tmp)
	// TMPPREFIX: zsh writes here-docs and =(...) there (default /tmp/zsh).
	sc.Env = append(slices.Clone(s.Env), "CLAUDE_CODE_TMPDIR="+tmp, "TMPPREFIX="+filepath.Join(tmp, "zsh"), "XDG_RUNTIME_DIR="+runtime)
	if len(s.GitConfig) > 0 {
		gc, gi := filepath.Join(tmp, ".gitconfig"), filepath.Join(tmp, ".gitignore_global")
		// strconv.Quote matches git's quoting for \ and " (a temp path).
		config := append(slices.Clone(s.GitConfig), "[core]\n\texcludesFile = "+strconv.Quote(gi)+"\n"...)
		if err := os.WriteFile(gi, s.GitIgnore, 0o600); err != nil {
			return 1, err
		}
		if err := os.WriteFile(gc, config, 0o600); err != nil {
			return 1, err
		}
		sc.Env = append(sc.Env, "GIT_CONFIG_GLOBAL="+gc)
	}
	s = &sc
	if b.linux && srtIsNode() {
		env, err := hupPreload(dir, sandboxEnv(s))
		if err != nil {
			return 1, err
		}
		s.Env = append(s.Env, env...)
	}
	set := b.settings(s, runtime, dir)
	js, err := json.Marshal(set)
	if err != nil {
		return 1, err
	}
	path := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(path, js, 0o600); err != nil {
		return 1, err
	}
	if !b.linux {
		return runCmd(ctx, "srt", append([]string{"--settings", path, "--"}, s.Argv...), s)
	}
	// F57: a srt that stops without its cleanup leaves its sandbox running
	// and a mount-point file per missing deny-write path: stop the orphans,
	// then remove the files.
	missing := missingPaths(append(slices.Clone(set.Filesystem.DenyWrite), SrtCwdDeny(s.Policy.Workdir)...))
	defer becomeSubreaper()()
	started, stopWinch := forwardWinch()
	defer stopWinch()
	code, err := runCmd(ctx, "srt", append([]string{"--settings", path, "--"}, s.Argv...), s, started)
	stopWinch()
	stderr := s.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	if stopOrphans(runtime) {
		fmt.Fprintln(stderr, "sandboxai: srt stopped without its cleanup; stopped the sandbox it left running (F57)")
	}
	sweepStubs(missing, MountPoints, stderr)
	return code, err
}
