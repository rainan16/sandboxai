package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rainan16/sandboxai/internal/platform"
	"github.com/rainan16/sandboxai/internal/proxy"
)

// SrtVersion is the only srt release we run. srt is a beta; a new release can
// change the sandbox, so we pin it and refuse anything else.
const SrtVersion = "0.0.83"

// srt: default backend on macOS. Runs the command under Anthropic's
// sandbox-runtime (`srt`), which builds the Seatbelt profile and its own
// filtering proxy. SandboxAI adds what srt lacks:
//   - a scrubbed environment (srt inherits the host env, gap W1)
//   - a generated settings file from flags and policy (W4)
//   - our key-injection proxy as srt's parentProxy (W2)
//   - a preflight that refuses to run if anything is missing (W7)
type srt struct{}

func (srt) Name() string { return "srt" }

// Check is the preflight: pinned srt, Node >= 22.12, ripgrep, sandbox-exec.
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
	sbx := Requirement{Name: "sandbox-exec"}
	if path, err := exec.LookPath("sandbox-exec"); err == nil {
		sbx.Have, sbx.OK = path, true
	} else {
		sbx.Problem = "sandbox-exec not found"
	}

	srtFix := "npm i -g @anthropic-ai/sandbox-runtime@" + SrtVersion
	srtReq := Requirement{Name: "srt", Want: SrtVersion}
	if v, err := toolVersion("srt"); err != nil {
		srtReq.Problem = "srt not found (" + srtFix + ")"
	} else if srtReq.Have = v; v != SrtVersion {
		srtReq.Problem = fmt.Sprintf("srt %s found, need %s (%s)", v, SrtVersion, srtFix)
	} else {
		srtReq.OK = true
	}

	node := Requirement{Name: "node", Want: ">= 22.12"}
	if v, err := toolVersion("node"); err != nil {
		node.Problem = "node not found (need >= 22.12; brew install node)"
	} else if node.Have = v; platform.VersionLess(v, "22.12") {
		node.Problem = "node " + v + " found, need >= 22.12"
	} else {
		node.OK = true
	}

	rg := Requirement{Name: "ripgrep"}
	if v, err := toolVersion("rg"); err != nil {
		rg.Problem = "ripgrep not found (brew install ripgrep)"
	} else {
		rg.Have, rg.OK = v, true
	}
	return []Requirement{sbx, srtReq, node, rg}
}

// toolVersion runs `name --version` and returns the first version-like word.
func toolVersion(name string) (string, error) {
	out, err := exec.Command(name, "--version").Output()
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
}

type srtNetwork struct {
	AllowedDomains []string        `json:"allowedDomains"`
	DeniedDomains  []string        `json:"deniedDomains"`
	ParentProxy    *srtParentProxy `json:"parentProxy,omitempty"`
	// AllowUnixSockets: dirs where the sandbox may bind and connect Unix sockets.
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

// buildSrtSettings translates the policy. runtime is the per-run socket dir
// (empty: no Unix sockets). extraDeny hides our own temp dir.
func buildSrtSettings(s *Session, runtime string, extraDeny ...string) srtSettings {
	pol := s.Policy
	deny := append(append([]string{}, pol.Deny...), extraDeny...)
	// Reads: hide whole regions (home), then re-open only what is granted.
	// srt keeps a deny that is more specific than an allowRead (e.g. **/.env).
	allowRead := append([]string{pol.Workdir}, pol.ReadOnly...)
	allowRead = append(allowRead, pol.ReadWrite...)
	set := srtSettings{
		Network: srtNetwork{
			AllowedDomains:    append([]string{}, pol.Network.AllowDomains...),
			DeniedDomains:     []string{},
			AllowLocalBinding: pol.LocalPorts(),
		},
		Filesystem: srtFilesystem{
			DenyRead:   append(append([]string{}, pol.HideRead...), deny...),
			AllowRead:  allowRead,
			AllowWrite: append([]string{pol.Workdir}, pol.ReadWrite...),
			DenyWrite:  append(append([]string{}, deny...), pol.DenyWrite...),
		},
		AllowPty: true,
	}
	if runtime != "" {
		set.Filesystem.AllowWrite = append(set.Filesystem.AllowWrite, runtime)
		set.Filesystem.AllowRead = append(set.Filesystem.AllowRead, runtime)
		set.Network.AllowUnixSockets = []string{runtime}
	}
	if s.ProxyTCP != "" {
		// srt checks its allow list first, then sends everything to our proxy,
		// which checks again and adds real keys on route hosts.
		for _, r := range pol.Network.Routes {
			set.Network.AllowedDomains = append(set.Network.AllowedDomains, proxy.RouteHost(r.Name))
		}
		// The token keeps other local processes (a sandbox with local ports
		// allowed) off our proxy; srt sends it as Proxy-Authorization.
		u := "http://" + s.ProxyTCP
		if s.ProxyToken != "" {
			u = "http://" + proxy.User + ":" + s.ProxyToken + "@" + s.ProxyTCP
		}
		set.Network.ParentProxy = &srtParentProxy{HTTP: u, HTTPS: u}
	}
	return set
}

func (srt) Plan(s *Session) (string, error) {
	if s.ProxyToken != "" {
		sc := *s
		sc.ProxyToken = "<per-run token>"
		s = &sc
	}
	js, err := json.MarshalIndent(buildSrtSettings(s, "<per-run runtime dir>"), "", "  ")
	if err != nil {
		return "", err
	}
	return "srt --settings <temp file, 0600> -- " + strings.Join(s.Argv, " ") +
		"\nTMPDIR, XDG_RUNTIME_DIR: private per-run dirs, removed on exit" +
		"\nenv: " + strings.Join(sandboxEnv(s), " ") +
		"\n\nsrt settings:\n" + string(js), nil
}

func (srt) Run(ctx context.Context, s *Session) (int, error) {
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
	s = &sc
	js, err := json.Marshal(buildSrtSettings(s, runtime, dir))
	if err != nil {
		return 1, err
	}
	path := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(path, js, 0o600); err != nil {
		return 1, err
	}
	return runCmd(ctx, "srt", append([]string{"--settings", path, "--"}, s.Argv...), s)
}
