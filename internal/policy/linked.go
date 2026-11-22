package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ConfigLink is a symlink on a deny-write path whose target the agent can
// write (G27).
type ConfigLink struct{ Link, Target string }

// LinkedConfig returns the symlinks on deny-write paths (the path itself or a
// folder between it and the writable folder holding it, such as
// .claude/skills -> ../skills in the workdir or ~/.claude/skills -> elsewhere
// with the claude preset) whose target the agent can write. Deny-write does
// not hold through such a link (srt matches the resolved path), so the agent
// can change what the agent loads on its next start outside the sandbox.
// sandboxai warns, it does not block: the user made the link (G27).
// Wildcard entries (macOS nested OpenCode config) are not checked.
func (p Policy) LinkedConfig() []ConfigLink {
	bases := append([]string{p.Workdir}, p.ReadWrite...)
	var writable []string
	for _, d := range bases {
		writable = append(writable, realPath(d))
	}
	under := func(path string, dirs []string) bool {
		return slices.ContainsFunc(dirs, func(d string) bool { return Within(path, d) })
	}
	seen := map[string]bool{}
	viaLink := map[string]bool{} // deny-write entries reached through a link
	var found []ConfigLink
	for _, entry := range p.DenyWrite {
		base := writableBase(entry, bases)
		if hasWildcard(entry) || base == "" {
			continue
		}
		rel, _ := filepath.Rel(base, entry)
		d := base
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			d = filepath.Join(d, part)
			fi, err := os.Lstat(d)
			if err != nil {
				break
			}
			if fi.Mode()&os.ModeSymlink == 0 {
				continue
			}
			viaLink[entry] = true
			if seen[d] {
				continue
			}
			seen[d] = true
			// Readlink, not only EvalSymlinks: the agent can create a
			// dangling link's target. Relative targets resolve against the
			// link's real folder, as the OS does.
			target, err := os.Readlink(d)
			if err != nil {
				break
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(realPath(filepath.Dir(d)), target)
			}
			if target = realPath(target); under(target, writable) {
				found = append(found, ConfigLink{d, target})
			}
			// Keep walking: a deeper link can still lead somewhere writable.
		}
	}
	// A target that is itself denied or deny-write (reached without a link)
	// stays blocked: no warning.
	var protected []string
	for _, d := range append(slices.Clone(p.Deny), p.DenyWrite...) {
		if !hasWildcard(d) && !viaLink[d] {
			protected = append(protected, realPath(d))
		}
	}
	var out []ConfigLink
	for _, l := range found {
		if !under(l.Target, protected) {
			out = append(out, l)
		}
	}
	return out
}

// writableBase returns the deepest of dirs holding path (unresolved, as the
// policy lists them), or "" when none does or path is one of them.
func writableBase(path string, dirs []string) string {
	best := ""
	for _, d := range dirs {
		d = filepath.Clean(d)
		if d != filepath.Clean(path) && Within(path, d) && len(d) > len(best) {
			best = d
		}
	}
	return best
}

// ClaudeConfigProtected returns the claude preset's writable config dir and
// the deny-write paths in it, for checks outside a run (`doctor`).
func ClaudeConfigProtected(home string) (string, []string) {
	dir := filepath.Join(home, ".claude")
	var out []string
	for _, f := range claudeDenyWrite {
		out = append(out, filepath.Join(dir, f))
	}
	return dir, out
}

// claudeDenyWrite: files in ~/.claude the host Claude Code runs or trusts.
// .config.json: legacy global config; the host reads it instead of
// ~/.claude.json when present, so it is as dangerous as that file.
var claudeDenyWrite = []string{"settings.json", "settings.local.json", "hooks", "skills", "plugins", "commands", "agents", "CLAUDE.md", "keybindings.json", "statusline-command.sh", ".config.json"}
