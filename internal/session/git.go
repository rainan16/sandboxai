package session

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rainan16/sandboxai/internal/gitpush"
	"github.com/rainan16/sandboxai/internal/platform"
	"github.com/rainan16/sandboxai/internal/policy"
)

// maxGitIgnore caps the global ignore file handed over.
const maxGitIgnore = 256 << 10

// gitGlobal returns the sandbox's global git config, holding only the host's
// user.name and user.email, and the host's global ignore patterns, or nils
// (gap F45). The home is hidden, so git inside cannot read ~/.gitconfig,
// which may hold tokens (credential, url.insteadOf, http headers), nor its
// default ignore file (a warning on every git add/status). Read with the
// workdir as the repo so includeIf (a work email per folder) picks the same
// values as on the host. Skipped when the run sets GIT_CONFIG_GLOBAL itself
// or the global config is readable inside (a grant: the whole file wins).
// Not GIT_AUTHOR_*/GIT_COMMITTER_* env vars: those would beat a repo's own
// user.email.
func gitGlobal(pol policy.Policy) (config, ignore []byte) {
	if _, ok := pol.SetEnv["GIT_CONFIG_GLOBAL"]; ok || slices.Contains(pol.Env, "GIT_CONFIG_GLOBAL") {
		return nil, nil
	}
	if globalGitConfigReadable(pol) {
		return nil, nil
	}
	git, err := platform.HostGit()
	if err != nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	get := func(flags ...string) string {
		args := append([]string{"-C", pol.Workdir, "config", "--global", "--includes"}, flags...)
		out, err := exec.CommandContext(ctx, git, args...).Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	b := strings.Builder{}
	b.WriteString("# sandboxai: identity from the host's git config only (gap F45)\n[user]\n")
	for _, key := range []string{"name", "email"} {
		if v := get("--get", "user."+key); v != "" {
			b.WriteString("\t" + key + " = " + gitQuote(v) + "\n")
		}
	}
	excludes := get("--path", "--get", "core.excludesFile")
	if excludes == "" {
		excludes = filepath.Join(xdgConfigHome(), "git", "ignore")
	}
	if fi, err := os.Stat(excludes); err == nil && fi.Mode().IsRegular() && fi.Size() <= maxGitIgnore {
		ignore, _ = os.ReadFile(excludes)
	}
	return []byte(b.String()), ignore
}

func xdgConfigHome() string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return xdg
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config")
}

// globalGitConfigReadable reports whether a grant opens the host's global
// git config (~/.gitconfig or $XDG_CONFIG_HOME/git/config) inside.
func globalGitConfigReadable(pol policy.Policy) bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	readable := slices.Concat([]string{pol.Workdir}, pol.ReadOnly, pol.ReadWrite)
	for _, f := range []string{filepath.Join(home, ".gitconfig"), filepath.Join(xdgConfigHome(), "git", "config")} {
		if slices.ContainsFunc(readable, func(d string) bool { return policy.Within(f, d) }) {
			return true
		}
	}
	return false
}

// gitQuote writes v as a quoted git config value.
func gitQuote(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\t", `\t`)
	return `"` + r.Replace(v) + `"`
}

// DropUnavailableGitRoutes removes the git routes whose host credential
// cannot be read now, with a warning, so the sandbox note (built later)
// does not promise pushes that cannot work.
func DropUnavailableGitRoutes(pol *policy.Policy, headers func(policy.Route) (map[string]string, error), w io.Writer) {
	for _, r := range slices.Clone(pol.Network.Routes) {
		if r.Source != "git-credential" {
			continue
		}
		if _, err := headers(r); err != nil {
			platform.Warn(w, fmt.Sprintf("git push to %s is not available in this run: %v", r.GitHost, err))
			pol.DropGitRoute(r.GitHost)
		}
	}
}

// credCache keeps a read git credential for a short time: one fetch or
// push makes several requests, and each would start git and its helper
// (Keychain, gh, GCM). A credential renewed on the host is picked up
// within credTTL.
var (
	credMu    sync.Mutex
	credCache = map[string]cachedCred{}
)

type cachedCred struct {
	value string
	at    time.Time
}

const credTTL = time.Minute

// gitCredential returns user:password, base64-encoded for Basic auth, from
// the host's git credential helpers (gh, glab, Git Credential Manager,
// macOS Keychain) for https://host (gap F46). Prompts are off: a run never
// waits for a password. It runs in the home folder, not the workdir: the
// agent can write repo config there, and a credential.helper in it would
// run on the host.
func gitCredential(host string) (string, error) {
	if host == "" {
		return "", fmt.Errorf("git credential: no host")
	}
	credMu.Lock()
	defer credMu.Unlock()
	if c, ok := credCache[host]; ok && time.Since(c.at) < credTTL {
		return c.value, nil
	}
	v, err := readGitCredential(host)
	if err == nil {
		credCache[host] = cachedCred{v, time.Now()}
	}
	return v, err
}

// readGitCredential runs `git credential fill` for https://host.
func readGitCredential(host string) (string, error) {
	git, err := platform.HostGit()
	if err != nil {
		return "", err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, git, "credential", "fill")
	cmd.Dir = home
	cmd.Env = append(gitpush.CleanEnv(), "GIT_TERMINAL_PROMPT=0", "GCM_INTERACTIVE=never")
	cmd.Stdin = strings.NewReader("protocol=https\nhost=" + host + "\n\n")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("no git credential for %s on the host (sign in there, e.g. `gh auth login` or `glab auth login`, then restart the run): %v", host, err)
	}
	var user, pass string
	for _, line := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimRight(line, "\r"), "=")
		switch k {
		case "username":
			user = v
		case "password":
			pass = v
		}
	}
	if pass == "" {
		return "", fmt.Errorf("no git credential for %s on the host (sign in there, e.g. `gh auth login`, then restart the run)", host)
	}
	if user == "" {
		user = "x-access-token"
	}
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass)), nil
}
