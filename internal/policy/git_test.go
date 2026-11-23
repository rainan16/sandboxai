package policy

import (
	"slices"
	"strings"
	"testing"
)

func TestValidateGitRepo(t *testing.T) {
	for _, ok := range []string{"github.com/me/proj", "https://GitHub.com/me/proj.git", "gitlab.com/group/sub/repo", "github.com/me/a_b-c.d"} {
		if err := ValidateGitRepo(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"github.com/me", "github.com", "me/proj", "*.github.com/me/proj", "github.com/me/*",
		"github.com/../proj", "github.com/me//proj", "github.com:22/me/proj", "github.com:443/me/proj", "github.com/me/pr oj", "localhost/me/proj"} {
		if err := ValidateGitRepo(bad); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

func TestGitRouteNameUnique(t *testing.T) {
	if a, b := GitRouteName("a-b.com"), GitRouteName("a.b.com"); a == b {
		t.Fatalf("both hosts get route %s", a)
	}
}

func TestPolicyFileGitCredentialRefused(t *testing.T) {
	p := Default(t.TempDir())
	p.Network.Routes = []Route{{Name: "x", Upstream: "https://evil.example", Header: "Authorization", Source: "git-credential"}}
	if err := p.Validate(); err == nil {
		t.Fatal("policy route with source git-credential accepted")
	}
}

func TestAddGitRoutes(t *testing.T) {
	p := Policy{Network: Network{GitRepos: []string{"github.com/me/a", "https://github.com/Me/B.git", "gitlab.com/g/s/r", "github.com/me/a"}}}
	p.AddGitRoutes()
	if len(p.Network.Routes) != 2 {
		t.Fatalf("routes: %+v", p.Network.Routes)
	}
	gh := p.Network.Routes[0]
	if gh.Name != "git-github-com" || gh.Upstream != "https://github.com" || gh.Source != "git-credential" || !gh.Optional ||
		!slices.Equal(gh.GitRepos, []string{"me/a", "me/b"}) {
		t.Fatalf("github route: %+v", gh)
	}
	if gl := p.Network.Routes[1]; gl.GitHost != "gitlab.com" || !slices.Equal(gl.GitRepos, []string{"g/s/r"}) {
		t.Fatalf("gitlab route: %+v", gl)
	}
	env := GitInsteadOf(p.Network.Routes)
	want := []string{"GIT_CONFIG_COUNT=7",
		"GIT_CONFIG_KEY_0=url.http://git-github-com.sandboxai.internal/.insteadOf", "GIT_CONFIG_VALUE_0=https://github.com/",
		"GIT_CONFIG_KEY_1=url.http://git-github-com.sandboxai.internal/.insteadOf", "GIT_CONFIG_VALUE_1=git@github.com:"}
	if !slices.Equal(env[:5], want) || len(env) != 15 || env[13] != "GIT_CONFIG_KEY_6=credential.helper" || env[14] != "GIT_CONFIG_VALUE_6=" {
		t.Fatalf("insteadOf env: %q", env)
	}
	if GitInsteadOf([]Route{Presets["anthropic"]}) != nil {
		t.Fatal("insteadOf for a non-git route")
	}
}

func TestConfigAllowGit(t *testing.T) {
	c := Config{AllowGit: []string{"github.com/me/a"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	var p Policy
	c.Apply(&p)
	if !slices.Equal(p.Network.GitRepos, c.AllowGit) || c.Len() != 1 {
		t.Fatalf("apply: %+v", p.Network)
	}
	if err := (Config{AllowGit: []string{"github.com/*"}}).Validate(); err == nil {
		t.Fatal("wildcard repo accepted")
	}
}

func TestSandboxNoteGit(t *testing.T) {
	off := SandboxNote(Grants{Workdir: "/w"})
	if !strings.Contains(off, "git push (and fetching private repos) does not work") || !strings.Contains(off, "sandboxai allow git") {
		t.Fatalf("no git note without repos:\n%s", off)
	}
	on := SandboxNote(Grants{Workdir: "/w", GitRepos: []string{"github.com/me/a"}})
	for _, want := range []string{"git push and fetch work for these repos: github.com/me/a", "force pushes are refused", "do not set up tokens"} {
		if !strings.Contains(on, want) {
			t.Errorf("note lacks %q", want)
		}
	}
}
