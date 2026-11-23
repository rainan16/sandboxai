package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/rainan16/sandboxai/internal/platform"
)

// Config is the user-global allow list in ~/.config/sandboxai/config.json,
// loaded on every run. It can only add access, the same way the run flags do.
// It lives outside any repo, so a cloned project cannot widen its own sandbox
// (gap G10), and the agent can neither read nor write it (Deny list).
type Config struct {
	AllowNet   []string `json:"allow_net,omitempty"`   // "gitlab.com", "*.gitlab.com"
	AllowRead  []string `json:"allow_read,omitempty"`  // absolute paths
	AllowWrite []string `json:"allow_write,omitempty"` // absolute paths
	Env        []string `json:"env,omitempty"`         // non-secret env vars passed through
	AllowGit   []string `json:"allow_git,omitempty"`   // "github.com/me/project": push and fetch with the host's git credential
	// Strict mode (Policy.Strict), off by default; `sandboxai strict on|off`.
	Strict bool `json:"strict,omitempty"`
	// AllowWebSearch: server-side web search in strict mode; `sandboxai allow web-search`.
	AllowWebSearch bool `json:"allow_web_search,omitempty"`
	// AllowLocalPorts: listen on and connect to local ports; `sandboxai allow local-ports`.
	AllowLocalPorts bool `json:"allow_local_ports,omitempty"`
}

// ConfigKinds are the list names `sandboxai allow` accepts.
var ConfigKinds = []string{"net", "read", "write", "env", "git"}

// ConfigPath is ~/.config/sandboxai/config.json.
func ConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "sandboxai", "config.json"), nil
}

// ClaudeTokenPath is where `sandboxai login claude` keeps the long-lived
// Claude token: next to the config, so on every run's deny list.
func ClaudeTokenPath() (string, error) {
	p, err := ConfigPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(p), "claude-token.json"), nil
}

// LoadConfig reads and validates the config at path. A missing file is an
// empty config.
func LoadConfig(path string) (Config, error) {
	c, err := ReadConfig(path)
	if err != nil {
		return c, err
	}
	if err := c.Validate(); err != nil {
		return c, fmt.Errorf("config %s: %w", path, err)
	}
	return c, nil
}

// LoadUserConfig loads and validates the user config at ConfigPath.
func LoadUserConfig() (string, Config, error) {
	path, err := ConfigPath()
	if err != nil {
		return "", Config{}, fmt.Errorf("config path: %w", err)
	}
	c, err := LoadConfig(path)
	return path, c, err
}

// ReadConfig reads the config at path without validating it, so `sandboxai
// allow` can list and remove entries that a newer check rejects.
func ReadConfig(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("read config: %w", err)
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("parse config %s: %w", path, err)
	}
	// Domains match in any case; older releases saved them as typed.
	c.AllowNet = LowerDomains(c.AllowNet)
	return c, nil
}

// Save writes the config to path (0600, parent dir created).
func (c Config) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// Validate rejects entries the sandbox could not enforce as written.
func (c Config) Validate() error {
	// Every error names the `allow rm` that removes the entry as saved.
	for _, l := range []struct {
		kind  string
		vals  []string
		check func(string) error
	}{
		{"net", c.AllowNet, ValidateDomain},
		{"read", c.AllowRead, ValidatePath},
		{"write", c.AllowWrite, ValidatePath},
		{"git", c.AllowGit, ValidateGitRepo},
		{"env", c.Env, ValidateEnv},
	} {
		for _, v := range l.vals {
			if err := l.check(v); err != nil {
				return fmt.Errorf("%w (remove it with `sandboxai allow rm %s %s`)", err, l.kind, shellWord(v))
			}
		}
	}
	return nil
}

// shellWordRE matches a word a POSIX shell takes literally.
var shellWordRE = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

// shellWord quotes s for a POSIX shell where needed, so a hint like `allow
// rm net *.*.example.com` can be pasted without the shell expanding it.
func shellWord(s string) string {
	if shellWordRE.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// List returns the entries of one kind (see ConfigKinds).
func (c *Config) List(kind string) (*[]string, error) {
	switch kind {
	case "net":
		return &c.AllowNet, nil
	case "read":
		return &c.AllowRead, nil
	case "write":
		return &c.AllowWrite, nil
	case "env":
		return &c.Env, nil
	case "git":
		return &c.AllowGit, nil
	}
	return nil, fmt.Errorf("unknown kind %q (want %s)", kind, strings.Join(ConfigKinds, ", "))
}

// Apply adds the config's entries to the policy.
func (c Config) Apply(p *Policy) {
	p.ReadOnly = append(p.ReadOnly, c.AllowRead...)
	p.ReadWrite = append(p.ReadWrite, c.AllowWrite...)
	p.Network.AllowDomains = append(p.Network.AllowDomains, c.AllowNet...)
	p.Env = append(p.Env, c.Env...)
	p.Network.GitRepos = append(p.Network.GitRepos, c.AllowGit...)
	// Only ever turns strict on: a policy file cannot switch it off again.
	p.Strict = p.Strict || c.Strict
	p.AllowWebSearch = p.AllowWebSearch || c.AllowWebSearch
	p.AllowLocalPorts = p.AllowLocalPorts || c.AllowLocalPorts
}

// Len is the number of allow entries (web-search and local-ports count as one each).
func (c Config) Len() int {
	n := len(c.AllowNet) + len(c.AllowRead) + len(c.AllowWrite) + len(c.Env) + len(c.AllowGit)
	for _, b := range []bool{c.AllowWebSearch, c.AllowLocalPorts} {
		if b {
			n++
		}
	}
	return n
}

// WebPorts are the ports an allow-list entry without ":PORT" opens (G5): a
// host allowed for HTTPS is not also an SSH, SMTP or database endpoint.
var WebPorts = []string{"443", "80"}

// SplitDomainPort splits an allow-list entry "example.com:8443" into host
// and port; port is "" when the entry has none.
func SplitDomainPort(d string) (host, port string) {
	if i := strings.LastIndexByte(d, ':'); i >= 0 {
		return d[:i], d[i+1:]
	}
	return d, ""
}

// DomainAllows is the one matching rule for an allow-list entry: host is
// lower case without a trailing dot. "*.example.com" matches subdomains
// only; an entry without a port allows WebPorts only.
func DomainAllows(entry, host, port string) bool {
	_, p := SplitDomainPort(entry)
	if (p == "" && !slices.Contains(WebPorts, port)) || (p != "" && p != port) {
		return false
	}
	return HostMatches(entry, host)
}

// HostMatches reports whether entry's host part matches host on any port.
func HostMatches(entry, host string) bool {
	h, _ := SplitDomainPort(strings.ToLower(entry))
	return h == host || (strings.HasPrefix(h, "*.") && strings.HasSuffix(host, h[1:]))
}

// SrtDomains is the allow list in srt's form: an entry without a port
// becomes one entry per web port, so srt enforces the same ports as our
// proxy (srt reads a portless entry as every port). Never nil: srt must get
// an empty list ("allowedDomains": []), not null.
func SrtDomains(ds []string) []string {
	out := []string{}
	for _, d := range ds {
		if _, p := SplitDomainPort(d); p != "" {
			out = append(out, d)
			continue
		}
		for _, p := range WebPorts {
			out = append(out, d+":"+p)
		}
	}
	return out
}

// ValidateDomain accepts what srt enforces: "example.com" or "*.example.com",
// optionally with ":PORT" (other ports than 443 and 80 need one, G5).
// Anything broader ("*gitlab.*", "*.com", "*") is rejected: it would also
// match hosts like gitlab.attacker.com.
func ValidateDomain(d string) error {
	bad := func(why string) error {
		return fmt.Errorf("invalid domain %q: %s; use example.com, *.example.com or example.com:8443", d, why)
	}
	if strings.Contains(d, "://") || strings.ContainsAny(d, "/[]") {
		return bad("no scheme or path")
	}
	host, port := SplitDomainPort(d)
	if strings.Contains(d, ":") {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port || strings.Contains(host, ":") {
			return bad("port must be a number from 1 to 65535")
		}
	}
	name := strings.TrimPrefix(host, "*.")
	if strings.Contains(name, "*") {
		return bad("wildcard only as a leading *.")
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 || slices.Contains(labels, "") {
		return bad("needs at least two labels, e.g. example.com")
	}
	return nil
}

// ValidatePath accepts an absolute folder or file below the home directory or
// elsewhere, but not "/", the home directory or a folder that contains it
// (e.g. /Users): any of these would undo the hidden home (gap G1), the way
// "*.com" would undo the host list. On WSL2 the same holds for the hidden
// Windows drives and the Windows user profiles on them.
func ValidatePath(p string) error {
	if !filepath.IsAbs(p) {
		return fmt.Errorf("invalid path %q: must be absolute", p)
	}
	// srt reads these as a glob (sandbox-utils containsGlobChars): ~/* would
	// grant all of home while looking like a folder below it (gaps G26).
	if hasWildcard(p) {
		return fmt.Errorf("invalid path %q: no wildcards (* ? [ ]); grant a folder", p)
	}
	// Checked as written and with symlinks resolved, so a link to ~ or / is
	// refused too (gaps G25); a path that does not exist yet is checked as
	// written.
	for _, c := range resolved(filepath.Clean(p)) {
		if c == filepath.Dir(c) || containsHome(c) {
			return fmt.Errorf("invalid path %q: too broad (the whole disk or home directory); grant a folder below it", p)
		}
		if h := detect(); h.WSL == 2 && windowsTooBroad(c, h) {
			return fmt.Errorf("invalid path %q: too broad (a Windows drive or user profile); grant a folder below it", p)
		}
	}
	return nil
}

// hasWildcard: a character srt reads as a glob.
func hasWildcard(p string) bool { return strings.ContainsAny(p, "*?[]") }

// resolved returns p and, if it differs, p with symlinks resolved.
func resolved(p string) []string {
	if r, err := filepath.EvalSymlinks(p); err == nil && r != p {
		return []string{p, r}
	}
	return []string{p}
}

// windowsTooBroad: dir contains /mnt or a Windows drive, or is a drive's
// Users folder or a profile in it (C:\Users\NAME is the Windows home:
// .ssh, AppData, browser profiles). drvfs is case-insensitive.
func windowsTooBroad(dir string, h platform.Info) bool {
	for _, root := range append(WSLHidden(h), h.WinDrives...) {
		if Within(root, dir) {
			return true
		}
	}
	for _, d := range h.WinDrives {
		if !Within(dir, d) {
			continue
		}
		rel, _ := filepath.Rel(d, dir)
		parts := strings.Split(rel, string(filepath.Separator))
		if strings.EqualFold(parts[0], "Users") && len(parts) <= 2 {
			return true
		}
	}
	return false
}

// containsHome reports whether dir is a home directory ($HOME or the
// account's own, see homes) or one of its parents, as written or resolved.
func containsHome(dir string) bool {
	return slices.ContainsFunc(homes(), func(home string) bool {
		return slices.ContainsFunc(resolved(filepath.Clean(home)), func(h string) bool { return Within(h, dir) })
	})
}

// secretWords mark a variable name as a credential. Matched on the
// upper-cased name split at "_", so TOKEN matches GITHUB_TOKEN but not
// TOKENIZER_MODE.
var secretWords = []string{"TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "KEY", "APIKEY", "CREDENTIAL", "CREDENTIALS", "AUTH", "PAT", "COOKIE"}

// ValidateEnv rejects pass-through variables that look like secrets
// (GITHUB_TOKEN, AWS_SECRET_ACCESS_KEY, ANTHROPIC_API_KEY): the agent must
// never see a credential (hard requirement 3). Give the agent an API with
// --secret instead, which keeps the key on the host.
func ValidateEnv(name string) error {
	if SecretName(name) {
		return fmt.Errorf("env %s looks like a secret and is never passed into the sandbox; use --secret for API keys (keys stay on the host)", name)
	}
	return nil
}

// SecretName reports whether a variable or header name looks like it holds
// a credential (GITHUB_TOKEN, x-api-key, Authorization).
func SecretName(name string) bool {
	n := strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
	if strings.HasSuffix(n, "AUTHORIZATION") {
		return true
	}
	return slices.ContainsFunc(strings.Split(n, "_"), func(w string) bool { return slices.Contains(secretWords, w) })
}
