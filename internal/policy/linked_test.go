package policy

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// G27: a symlink on a deny-write path is reported when the agent can write
// its target: link on the path or a parent, dangling, granted target, a
// deeper link below a read-only parent link, a symlinked workdir, a preset
// config dir (~/.claude); not for plain folders, read-only or deny-write
// targets, or links off the deny-write list.
func TestLinkedConfig(t *testing.T) {
	root := t.TempDir()
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r // macOS: /var -> /private/var
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		t.Helper()
		must(os.MkdirAll(filepath.Dir(name), 0o755))
		if err := os.Symlink(target, name); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	mkdir := func(p ...string) {
		t.Helper()
		for _, d := range p {
			must(os.MkdirAll(d, 0o755))
		}
	}
	type tc struct {
		setup  func(work, outside, home string) []ConfigLink // returns the expected links
		grant  bool                                          // grant `outside` read-write
		claude bool                                          // add the claude preset's ~/.claude rules
		linkWD bool                                          // run from a symlink to the workdir
		only   string                                        // deny-write only this workdir path (no help from sibling entries)
	}
	for name, c := range map[string]tc{
		"skills link": {setup: func(w, _, _ string) []ConfigLink {
			mkdir(filepath.Join(w, "skills"))
			link(filepath.Join("..", "skills"), filepath.Join(w, ".claude", "skills"))
			return []ConfigLink{{filepath.Join(w, ".claude", "skills"), filepath.Join(w, "skills")}}
		}},
		"parent link": {setup: func(w, _, _ string) []ConfigLink {
			mkdir(filepath.Join(w, "dotclaude"))
			link("dotclaude", filepath.Join(w, ".claude"))
			return []ConfigLink{{filepath.Join(w, ".claude"), filepath.Join(w, "dotclaude")}}
		}},
		"dangling": {setup: func(w, _, _ string) []ConfigLink {
			link("missing", filepath.Join(w, ".opencode"))
			return []ConfigLink{{filepath.Join(w, ".opencode"), filepath.Join(w, "missing")}}
		}},
		"outside read-only": {setup: func(w, o, _ string) []ConfigLink {
			link(o, filepath.Join(w, ".opencode"))
			return nil
		}},
		"outside granted": {grant: true, setup: func(w, o, _ string) []ConfigLink {
			link(o, filepath.Join(w, ".opencode"))
			return []ConfigLink{{filepath.Join(w, ".opencode"), o}}
		}},
		"deeper link below read-only parent link": {only: ".claude/skills", setup: func(w, o, _ string) []ConfigLink {
			mkdir(filepath.Join(w, "skills"))
			link(o, filepath.Join(w, ".claude"))
			link(filepath.Join(w, "skills"), filepath.Join(o, "skills"))
			return []ConfigLink{{filepath.Join(w, ".claude", "skills"), filepath.Join(w, "skills")}}
		}},
		"target is deny-write": {setup: func(w, _, _ string) []ConfigLink {
			mkdir(filepath.Join(w, ".opencode", "skills"))
			link(filepath.Join("..", ".opencode", "skills"), filepath.Join(w, ".claude", "skills"))
			return nil
		}},
		"symlinked workdir, relative target": {linkWD: true, setup: func(w, _, _ string) []ConfigLink {
			mkdir(filepath.Join(w, "shared"))
			link(filepath.Join("..", "shared"), filepath.Join(w, ".claude", "skills"))
			return []ConfigLink{{filepath.Join(filepath.Dir(w), "wd-link", ".claude", "skills"), filepath.Join(w, "shared")}}
		}},
		"claude config dir": {claude: true, setup: func(_, _, h string) []ConfigLink {
			mkdir(filepath.Join(h, ".claude", "my-skills"))
			link("my-skills", filepath.Join(h, ".claude", "skills"))
			return []ConfigLink{{filepath.Join(h, ".claude", "skills"), filepath.Join(h, ".claude", "my-skills")}}
		}},
		"other file": {setup: func(w, _, _ string) []ConfigLink {
			mkdir(filepath.Join(w, "skills"))
			link("skills", filepath.Join(w, "notes"))
			return nil
		}},
		"plain folders": {setup: func(w, _, _ string) []ConfigLink {
			mkdir(filepath.Join(w, ".claude", "skills"), filepath.Join(w, ".opencode"))
			return nil
		}},
	} {
		dir := filepath.Join(root, name)
		work, outside, home := filepath.Join(dir, "work"), filepath.Join(dir, "outside"), filepath.Join(dir, "home")
		mkdir(work, outside, home)
		want := c.setup(work, outside, home)
		wd := work
		if c.linkWD {
			wd = filepath.Join(dir, "wd-link")
			link("work", wd)
		}
		p := Policy{Workdir: wd, DenyWrite: projectAgentConfig(wd)}
		if c.only != "" {
			p.DenyWrite = []string{filepath.Join(wd, filepath.FromSlash(c.only))}
		}
		if c.grant {
			p.ReadWrite = append(p.ReadWrite, outside)
		}
		if c.claude {
			cdir, protected := ClaudeConfigProtected(home)
			p.ReadWrite = append(p.ReadWrite, cdir)
			p.DenyWrite = append(p.DenyWrite, protected...)
		}
		if got := p.LinkedConfig(); !slices.Equal(got, want) {
			t.Errorf("%s: LinkedConfig = %v, want %v", name, got, want)
		}
	}
}
