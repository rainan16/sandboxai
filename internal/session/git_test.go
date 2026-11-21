package session

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rainan16/sandboxai/internal/policy"
)

// gitHost fakes the host's global git config: a scratch HOME whose
// ~/.gitconfig holds an identity next to tokens.
func gitHost(t *testing.T, config string) (home, work string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	// Real path: git matches includeIf gitdir against it (macOS /var -> /private/var).
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("GIT_CONFIG_GLOBAL", "")
	os.Unsetenv("GIT_CONFIG_GLOBAL")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	work = filepath.Join(home, "work", "proj")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", work, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	return home, work
}

// Only the identity reaches the sandbox, never credentials or URL rewrites.
func TestGitConfigIdentityOnly(t *testing.T) {
	_, work := gitHost(t, `[user]
	name = Ada \"the\" Lovelace
	email = ada@example.com
[credential]
	helper = store --file /secret
[url "https://TOKEN123@github.com/"]
	insteadOf = https://github.com/
[http]
	extraHeader = Authorization: Bearer TOKEN456
`)
	cfg, _ := gitGlobal(policy.Policy{Workdir: work})
	got := string(cfg)
	for _, want := range []string{`name = "Ada \"the\" Lovelace"`, `email = "ada@example.com"`} {
		if !strings.Contains(got, want) {
			t.Errorf("gitGlobal missing %q:\n%s", want, got)
		}
	}
	for _, leak := range []string{"TOKEN", "credential", "secret", "insteadOf", "extraHeader"} {
		if strings.Contains(got, leak) {
			t.Errorf("gitGlobal leaks %q:\n%s", leak, got)
		}
	}
	// git inside reads it as written.
	gc := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(gc, []byte(got), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("git", "config", "--file", gc, "--get", "user.name").Output()
	if err != nil || strings.TrimSpace(string(out)) != `Ada "the" Lovelace` {
		t.Errorf("git reads user.name = %q, %v", out, err)
	}
}

// includeIf picks the identity for the workdir, as on the host.
func TestGitConfigIncludeIf(t *testing.T) {
	home, work := gitHost(t, "")
	inc := filepath.Join(home, "work.inc")
	os.WriteFile(inc, []byte("[user]\n\temail = ada@work.example\n"), 0o600)
	cfg := "[user]\n\temail = ada@home.example\n[includeIf \"gitdir:" + filepath.Join(home, "work") + "/\"]\n\tpath = " + inc + "\n"
	os.WriteFile(filepath.Join(home, ".gitconfig"), []byte(cfg), 0o600)
	if got, _ := gitGlobal(policy.Policy{Workdir: work}); !strings.Contains(string(got), "ada@work.example") {
		t.Errorf("gitGlobal = %q, want the work email", got)
	}
}

// The global ignore patterns come along: the default XDG file, or the one
// core.excludesFile names. No identity is still a config (it carries them).
func TestGitConfigIgnore(t *testing.T) {
	home, work := gitHost(t, "")
	xdg := filepath.Join(home, ".config", "git")
	os.MkdirAll(xdg, 0o755)
	os.WriteFile(filepath.Join(xdg, "ignore"), []byte(".DS_Store\n"), 0o600)
	cfg, ignore := gitGlobal(policy.Policy{Workdir: work})
	if cfg == nil || string(ignore) != ".DS_Store\n" {
		t.Errorf("default ignore: config %q, ignore %q", cfg, ignore)
	}
	own := filepath.Join(home, ".my-ignore")
	os.WriteFile(own, []byte("*.swp\n"), 0o600)
	os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[core]\n\texcludesFile = ~/.my-ignore\n"), 0o600)
	if _, ignore := gitGlobal(policy.Policy{Workdir: work}); string(ignore) != "*.swp\n" {
		t.Errorf("core.excludesFile: ignore %q, want *.swp", ignore)
	}
}

func TestGitConfigSkipped(t *testing.T) {
	home, work := gitHost(t, "[user]\n\temail = ada@example.com\n")
	for name, pol := range map[string]policy.Policy{
		"own GIT_CONFIG_GLOBAL (set_env)": {Workdir: work, SetEnv: map[string]string{"GIT_CONFIG_GLOBAL": "/x"}},
		"own GIT_CONFIG_GLOBAL (--env)":   {Workdir: work, Env: []string{"GIT_CONFIG_GLOBAL"}},
		"~/.gitconfig granted":            {Workdir: work, ReadOnly: []string{filepath.Join(home, ".gitconfig")}},
		"XDG git config granted":          {Workdir: work, ReadOnly: []string{filepath.Join(home, ".config", "git")}},
	} {
		if cfg, ignore := gitGlobal(pol); cfg != nil || ignore != nil {
			t.Errorf("%s: gitGlobal = %q, %q, want nil", name, cfg, ignore)
		}
	}
}

func TestGitCredential(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("GIT_CONFIG_GLOBAL", "/nonexistent") // dropped: the host's global config is used
	cfg := "[credential \"https://example.com\"]\n\thelper = \"!f() { echo username=me; echo password=s3cret; }; f\"\n"
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := gitCredential("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if want := base64.StdEncoding.EncodeToString([]byte("me:s3cret")); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// No helper for this host and no prompt: an error, not a hang.
	if _, err := gitCredential("other.example.org"); err == nil || !strings.Contains(err.Error(), "no git credential") {
		t.Fatalf("other host: %v", err)
	}
}

func TestStartGitInsteadOf(t *testing.T) {
	pol := policy.Policy{Workdir: t.TempDir(), Network: policy.Network{GitRepos: []string{"github.com/me/a", "gitlab.com/g/r"}}}
	pol.AddGitRoutes()
	headers := func(r policy.Route) (map[string]string, error) {
		if r.GitHost == "gitlab.com" {
			return nil, errors.New("no credential")
		}
		return nil, nil
	}
	s, cleanup, err := Start(context.Background(), pol, []string{"true"}, log.New(io.Discard, "", 0), headers)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	env := strings.Join(s.Env, "\n")
	if !strings.Contains(env, "GIT_CONFIG_COUNT=4\n") || !strings.Contains(env, "git-github-com.sandboxai.internal") || strings.Contains(env, "gitlab") {
		t.Fatalf("env:\n%s", env)
	}
}

func TestDropUnavailableGitRoutes(t *testing.T) {
	pol := policy.Policy{Network: policy.Network{GitRepos: []string{"github.com/me/a", "gitlab.com/g/r", "https://GitHub.com/me/a.git"}}}
	pol.AddGitRoutes()
	var warn strings.Builder
	DropUnavailableGitRoutes(&pol, func(r policy.Route) (map[string]string, error) {
		if r.GitHost == "gitlab.com" {
			return nil, errors.New("no login")
		}
		return nil, nil
	}, &warn)
	if n, hosts := pol.GitRouteRepos(); n != 1 || len(hosts) != 1 || hosts[0] != "github.com" {
		t.Fatalf("routes left: %d %v", n, hosts)
	}
	if len(pol.Network.GitRepos) != 2 || strings.Contains(strings.Join(pol.Network.GitRepos, " "), "gitlab") {
		t.Fatalf("repos left: %v", pol.Network.GitRepos)
	}
	if !strings.Contains(warn.String(), "git push to gitlab.com is not available in this run: no login") {
		t.Fatalf("warning: %q", warn.String())
	}
}

// One fetch or push makes several requests: the helper runs once.
func TestGitCredentialCached(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	calls := filepath.Join(home, "calls")
	cfg := "[credential \"https://cache.example\"]\n\thelper = \"!f() { echo x >> '" + calls + "'; echo username=me; echo password=p; }; f\"\n"
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := gitCredential("cache.example"); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(calls)
	if n := strings.Count(string(b), "x"); n != 1 {
		t.Fatalf("helper ran %d times, want 1", n)
	}
}
