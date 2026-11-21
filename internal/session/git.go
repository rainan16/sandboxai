package session

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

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
	git, err := exec.LookPath("git")
	if err != nil {
		return nil, nil
	}
	// macOS ships a /usr/bin/git stub that opens an install dialog when the
	// developer tools are missing.
	if runtime.GOOS == "darwin" && git == "/usr/bin/git" && exec.Command("xcode-select", "-p").Run() != nil {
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
