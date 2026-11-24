package policy

import (
	"fmt"
	"slices"
	"strings"
)

// Git route (gap F46): git inside reaches an allowed repo through a route
// per git host, and the proxy adds the host's git credential (`git
// credential fill`) to that repo's requests only. Pushes are refused when
// they delete a ref or are not a fast-forward.

// GitRouteName is the route of one git host: github.com -> git-github-com.
// A '-' in the host is doubled first, so a-b.com and a.b.com get
// different routes.
func GitRouteName(host string) string {
	return "git-" + strings.ReplaceAll(strings.ReplaceAll(host, "-", "--"), ".", "-")
}

// NormalizeGitRepo lower-cases a repo spec and drops a scheme, a trailing
// ".git" and slashes: "https://GitHub.com/o/r.git" -> "github.com/o/r".
func NormalizeGitRepo(s string) string {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	s = strings.TrimSuffix(strings.Trim(s, "/"), ".git")
	return strings.ToLower(strings.Trim(s, "/"))
}

// ValidateGitRepo accepts HOST/OWNER/REPO (GitLab: HOST/GROUP/.../REPO),
// exactly one repo: no wildcards, no "." or ".." segments.
func ValidateGitRepo(s string) error {
	bad := func(why string) error {
		return fmt.Errorf("invalid git repo %q: %s; use HOST/OWNER/REPO, e.g. github.com/me/project", s, why)
	}
	n := NormalizeGitRepo(s)
	parts := strings.Split(n, "/")
	if len(parts) < 3 {
		return bad("needs a host, an owner and a repo")
	}
	if strings.HasPrefix(parts[0], "*.") || strings.Contains(parts[0], ":") || ValidateDomain(parts[0]) != nil {
		return bad("the host must be a domain such as github.com")
	}
	for _, p := range parts[1:] {
		if p == "" || p == "." || p == ".." || strings.Trim(p, "abcdefghijklmnopqrstuvwxyz0123456789._-") != "" {
			return bad("owner and repo take letters, digits, '.', '_' and '-' only")
		}
	}
	return nil
}

// GitHosts returns the hosts of the allowed repos, sorted.
func (p Policy) GitHosts() []string {
	var hosts []string
	for _, r := range p.Network.GitRepos {
		h, _, _ := strings.Cut(NormalizeGitRepo(r), "/")
		if !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	slices.Sort(hosts)
	return hosts
}

// AddGitRoutes adds one route per git host of the allowed repos. Optional:
// a host without a git credential warns at start and the run goes on.
func (p *Policy) AddGitRoutes() {
	for _, host := range p.GitHosts() {
		var repos []string
		for _, r := range p.Network.GitRepos {
			r = NormalizeGitRepo(r)
			if h, path, _ := strings.Cut(r, "/"); h == host && !slices.Contains(repos, path) {
				repos = append(repos, path)
			}
		}
		p.SetRoute(Route{Name: GitRouteName(host), Upstream: "https://" + host, Header: "Authorization", Prefix: "Basic ",
			Source: "git-credential", GitHost: host, GitRepos: repos, Optional: true})
	}
}

// GitRouteRepos counts the repos on the git routes (unique, normalized)
// and returns their hosts.
func (p Policy) GitRouteRepos() (n int, hosts []string) {
	for _, r := range p.Network.Routes {
		if r.Source == "git-credential" {
			n += len(r.GitRepos)
			hosts = append(hosts, r.GitHost)
		}
	}
	return n, hosts
}

// DropGitRoute removes the git route of host and its repos.
func (p *Policy) DropGitRoute(host string) {
	p.Network.Routes = slices.DeleteFunc(p.Network.Routes, func(r Route) bool {
		return r.Source == "git-credential" && r.GitHost == host
	})
	p.Network.GitRepos = slices.DeleteFunc(p.Network.GitRepos, func(r string) bool {
		h, _, _ := strings.Cut(NormalizeGitRepo(r), "/")
		return h == host
	})
}

// GitInsteadOf is the git config, as GIT_CONFIG_COUNT variables, that sends
// the HTTPS and SSH URLs of each git route's host to the route.
func GitInsteadOf(routes []Route) []string {
	var kv [][2]string
	for _, r := range routes {
		if r.Source != "git-credential" {
			continue
		}
		key := "url.http://" + RouteHost(r.Name) + "/.insteadOf"
		for _, from := range []string{"https://" + r.GitHost + "/", "git@" + r.GitHost + ":", "ssh://git@" + r.GitHost + "/"} {
			kv = append(kv, [2]string{key, from})
		}
	}
	if len(kv) == 0 {
		return nil
	}
	// No credential helper inside: none can work there (Keychain and
	// ~/.git-credentials are denied), and git would try to save srt's proxy
	// login after every request ("failed to store: -60008" on macOS).
	kv = append(kv, [2]string{"credential.helper", ""})
	env := []string{fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(kv))}
	for i, e := range kv {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, e[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, e[1]))
	}
	return env
}
