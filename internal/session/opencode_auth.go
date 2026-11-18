package session

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/rainan16/sandboxai/internal/policy"
)

// OpenCode keeps API keys and logins (GitHub Copilot) from `opencode auth login` in its database, which
// the sandbox never sees (the preset gives it its own). We read the active
// key on the host with `opencode auth export NAME` (time limit, outside the
// project), once per run. The proxy asks once at start, so a missing key
// stops the run before it begins.
var openCodeKeys struct {
	sync.Mutex
	m        map[string]string
	endpoint map[string]string // Copilot: the API the host login uses
}

func openCodeKey(bin, name string) (string, error) {
	c := &openCodeKeys
	c.Lock()
	defer c.Unlock()
	if k := c.m[name]; k != "" {
		return k, nil
	}
	if bin == "" {
		// Only the preset sets the binary (never a policy file), after
		// checking the sandbox cannot have planted it.
		return "", fmt.Errorf("no OpenCode binary for the %s key (set by the opencode preset only)", name)
	}
	out, err := openCodeExport(bin, name)
	if err != nil {
		return "", fmt.Errorf("cannot read the OpenCode %s key on the host (`opencode auth export %s`): %w", name, name, err)
	}
	var creds []struct {
		Active bool `json:"active"`
		Value  struct {
			Type     string `json:"type"`
			Key      string `json:"key"`
			Refresh  string `json:"refresh"`
			Metadata struct {
				APIEndpoint   string `json:"apiEndpoint"`
				EnterpriseURL string `json:"enterpriseUrl"`
			} `json:"metadata"`
		} `json:"value"`
	}
	if err := json.Unmarshal(out, &creds); err != nil {
		return "", fmt.Errorf("unexpected `opencode auth export %s` output: %w", name, err)
	}
	key, endpoint := "", ""
	for _, cr := range creds {
		v := cr.Value
		switch {
		case name == policy.CopilotRoute && v.Type == "oauth" && v.Refresh != "" && (key == "" || cr.Active):
			// OpenCode sends the stored GitHub token itself (refresh) to the
			// API its login names (plan hosts such as api.business.githubcopilot.com,
			// or copilot-api.<enterprise host>), as OpenCode on the host does.
			key, endpoint = v.Refresh, copilotEndpoint(v.Metadata.APIEndpoint, v.Metadata.EnterpriseURL)
		case name != policy.CopilotRoute && v.Type == "key" && v.Key != "" && (key == "" || cr.Active):
			key = v.Key
		}
	}
	if name == policy.CopilotRoute && key != "" {
		if u, err := url.Parse(endpoint); err != nil || u.Scheme != "https" || u.Host == "" {
			return "", fmt.Errorf("the GitHub Copilot login on the host names API %q, not an https URL", endpoint)
		}
	}
	if key == "" && name == policy.CopilotRoute {
		return "", fmt.Errorf("no GitHub Copilot login on the host: run `opencode auth login` and choose GitHub Copilot")
	}
	if key == "" {
		return "", fmt.Errorf("no API key for %s on the host: run `opencode auth login` or export the key variable", name)
	}
	if c.m == nil {
		c.m, c.endpoint = map[string]string{}, map[string]string{}
	}
	c.m[name], c.endpoint[name] = key, endpoint
	return key, nil
}

// copilotEndpoint is the API OpenCode uses for a Copilot login: the stored
// apiEndpoint, else copilot-api.<enterprise host>, else the default. An
// enterprise URL with a port, path or user part is not guessed at: "" (the
// login is then refused).
func copilotEndpoint(apiEndpoint, enterprise string) string {
	if apiEndpoint != "" {
		return strings.TrimRight(apiEndpoint, "/")
	}
	if enterprise == "" {
		return policy.CopilotUpstream
	}
	if !strings.Contains(enterprise, "://") {
		enterprise = "https://" + enterprise
	}
	u, err := url.Parse(enterprise)
	if err != nil || u.Port() != "" || strings.Trim(u.Path, "/") != "" || u.User != nil || u.Hostname() == "" {
		return ""
	}
	return "https://copilot-api." + u.Hostname()
}

// openCodeUpstream points an OpenCode login route at the API its host login
// names (read with its credential; empty in a dry run, nothing read).
func openCodeUpstream(r policy.Route) policy.Route {
	if r.Source != "opencode-auth" {
		return r
	}
	c := &openCodeKeys
	c.Lock()
	defer c.Unlock()
	if ep := c.endpoint[r.Name]; ep != "" {
		r.Upstream = ep
	}
	return r
}

// openCodeExport prints the stored credentials of one integration. A variable
// so tests do not touch the real store.
var openCodeExport = func(bin, name string) ([]byte, error) {
	return policy.HostOpenCode(bin, "auth", "export", name)
}
