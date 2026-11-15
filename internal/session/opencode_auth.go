package session

import (
	"encoding/json"
	"fmt"
	"sync"

	"github.com/rainan16/sandboxai/internal/policy"
)

// OpenCode keeps API keys from `opencode auth login` in its database, which
// the sandbox never sees (the preset gives it its own). We read the active
// key on the host with `opencode auth export NAME` (time limit, outside the
// project), once per run. The proxy asks once at start, so a missing key
// stops the run before it begins.
var openCodeKeys struct {
	sync.Mutex
	m map[string]string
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
			Type string `json:"type"`
			Key  string `json:"key"`
		} `json:"value"`
	}
	if err := json.Unmarshal(out, &creds); err != nil {
		return "", fmt.Errorf("unexpected `opencode auth export %s` output: %w", name, err)
	}
	key := ""
	for _, cr := range creds {
		if cr.Value.Type == "key" && cr.Value.Key != "" && (key == "" || cr.Active) {
			key = cr.Value.Key
		}
	}
	if key == "" {
		return "", fmt.Errorf("no API key for %s on the host: run `opencode auth login` or export the key variable", name)
	}
	if c.m == nil {
		c.m = map[string]string{}
	}
	c.m[name] = key
	return key, nil
}

// openCodeExport prints the stored credentials of one integration. A variable
// so tests do not touch the real store.
var openCodeExport = func(bin, name string) ([]byte, error) {
	return policy.HostOpenCode(bin, "auth", "export", name)
}
