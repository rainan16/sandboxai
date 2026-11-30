package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestGlobRegexp(t *testing.T) {
	for _, c := range []struct {
		glob, path string
		want       bool
	}{
		{"**/.env", "/w/.env", true},
		{"**/.env", "/w/a/b/.env", true},
		{"**/.env", ".env", true},
		{"**/.env", "/w/test.env", false},
		{"**/.env", "/w/.env.local", false},
		{"**/.env.*", "/w/.env.local", true},
		{"**/.env.*", "/w/.env", false},
		{"**/.env.*", "/w/.envrc", false},
		{"**/.envrc", "/w/.envrc", true},
		{"/x/**/.env", "/x/.env", true},
		{"/x/**/.env", "/x/a/b/.env", true},
		{"/x/**/.env", "/y/.env", false},
		{"/x/*.pem", "/x/k.pem", true},
		{"/x/*.pem", "/x/a/k.pem", false},
		{"/x/key?", "/x/key1", true},
		{"/x/[ab].txt", "/x/b.txt", true},
		{"/x/[ab].txt", "/x/c.txt", false},
		{"/x/[!ab].txt", "/x/c.txt", true},
		{"/x/[!ab].txt", "/x/a.txt", false},
		{"/x/[]a].txt", "/x/].txt", true},
		{"/x/[a", "/x/[a", true},
		{"/x/a.b", "/x/aXb", false}, // dots are literal
	} {
		if got := globRegexp(c.glob).MatchString(c.path); got != c.want {
			t.Errorf("glob %q on %q = %v, want %v", c.glob, c.path, got, c.want)
		}
	}
}

// A grant opens a deny entry only when it is the entry or lies inside it:
// srt keeps a deny more specific than the grant (macOS and Linux, 0.0.83).
func TestOpenedDenies(t *testing.T) {
	p := Policy{
		Workdir: "/w",
		Deny:    []string{"/h/.ssh", "/h/.config/gh", "**/.env", "**/.env.*", "**/.envrc"},
	}
	for _, c := range []struct {
		grant string
		deny  string // "" = opens nothing
	}{
		{"/h/.ssh", "/h/.ssh"},
		{"/h/.ssh/known_hosts", "/h/.ssh"},
		{"/h/.config", ""}, // folder above a deny: the deny stays
		{"/h/.config/gh/hosts.yml", "/h/.config/gh"},
		{"/w/.env", "**/.env"},
		{"/o/.env.local", "**/.env.*"},
		{"/o/.env.d/sub", ""}, // a matching folder above, but not inside a grant: no deny reaches it
		{"/w/test.env", ""},
		{"/o/.envs", ""},
		{"/o", ""},
	} {
		q := p
		q.ReadOnly = []string{c.grant}
		got := q.OpenedDenies()
		var want []OpenedDeny
		if c.deny != "" {
			want = []OpenedDeny{{c.grant, c.deny}}
		}
		if !slices.Equal(got, want) {
			t.Errorf("grant %s: got %v, want %v", c.grant, got, want)
		}
	}
	// read_write grants and the workdir count too; a relative glob never
	// matches the workdir itself (srt anchors it there).
	q := p
	q.Workdir = "/h/.ssh/proj"
	q.ReadWrite = []string{"/w/.envrc"}
	want := []OpenedDeny{{"/h/.ssh/proj", "/h/.ssh"}, {"/w/.envrc", "**/.envrc"}}
	if got := q.OpenedDenies(); !slices.Equal(got, want) {
		t.Errorf("workdir and read_write: got %v, want %v", got, want)
	}
	q = p
	q.Workdir = "/src/.env.d"
	if got := q.OpenedDenies(); len(got) > 0 {
		t.Errorf("workdir named like an env file: got %v", got)
	}
}

// A grant through a symlink opens what the link leads to.
func TestOpenedDeniesSymlink(t *testing.T) {
	dir := t.TempDir()
	ssh := filepath.Join(dir, ".ssh")
	if err := os.Mkdir(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "keys")
	if err := os.Symlink(ssh, link); err != nil {
		t.Fatal(err)
	}
	p := Policy{Workdir: "/w", ReadOnly: []string{link}, Deny: []string{ssh}}
	if got := p.OpenedDenies(); len(got) != 1 || got[0].Grant != link {
		t.Errorf("got %v, want the link %s", got, link)
	}
}

// Relative deny globs are repeated below every granted folder: srt anchors
// them to its working folder only, which left env files in grants readable.
func TestReadDenyAnchorsGlobs(t *testing.T) {
	wd, other := t.TempDir(), t.TempDir()
	file := filepath.Join(other, "test.env")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p := Policy{
		Workdir:   wd,
		ReadOnly:  []string{other, file, filepath.Join(other, "missing")},
		ReadWrite: []string{other},
		Deny:      []string{"/h/.ssh", "**/.env"},
	}
	got := p.ReadDeny()
	for _, w := range []string{"/h/.ssh", "**/.env", filepath.Join(other, "**/.env")} {
		if !slices.Contains(got, w) {
			t.Errorf("ReadDeny misses %s: %v", w, got)
		}
	}
	for _, g := range got {
		if g == filepath.Join(wd, "**/.env") || g == filepath.Join(file, "**/.env") || g == filepath.Join(other, "missing", "**/.env") || g == "/h/.ssh/**/.env" {
			t.Errorf("ReadDeny anchors to the workdir (the relative entry covers it), a file, a missing path or a deny entry: %s", g)
		}
	}
	if n := len(got); n != len(slices.Compact(slices.Sorted(slices.Values(got)))) {
		t.Errorf("ReadDeny has duplicates: %v", got)
	}
}

// The presets' own grants open no deny entry: the red warning only ever
// names the user's grants.
func TestPresetsOpenNoDeny(t *testing.T) {
	home, wd := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	// No agent binaries: Setup would ask them (versions, stored logins).
	t.Setenv("PATH", "")
	for _, name := range []string{"claude", "opencode", "bash"} {
		p := Default(wd)
		Agents[name].Setup(&p, home, []string{name})
		if got := p.OpenedDenies(); len(got) > 0 {
			t.Errorf("preset %s opens %v", name, got)
		}
	}
}

// A write grant opened by a glob deny comes back as a literal write deny
// (Linux srt lets it beat the glob, not a literal one); a missing one does
// not (srt on Linux would put /dev/null there).
func TestOpenedWriteGrants(t *testing.T) {
	wd := t.TempDir()
	env, local, missing, src := filepath.Join(wd, ".env"), filepath.Join(wd, ".env.local"), filepath.Join(wd, ".env.prod"), filepath.Join(wd, "src")
	for _, f := range []string{env, local} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := Policy{
		Workdir:   wd,
		ReadOnly:  []string{local},
		ReadWrite: []string{env, missing, src, "/h/.ssh/known_hosts"},
		Deny:      []string{"**/.env", "**/.env.*", "/h/.ssh"},
	}
	want := resolved(env) // written and, in a symlinked temp dir, resolved
	if got := p.OpenedWriteGrants(); !slices.Equal(got, want) {
		t.Errorf("OpenedWriteGrants = %v, want %v", got, want)
	}
}

// A granted folder inside another one, or inside the workdir, gets no
// patterns of its own: srt on Linux would scan it twice at start.
func TestReadDenySkipsNestedRoots(t *testing.T) {
	wd, other := t.TempDir(), t.TempDir()
	for _, d := range []string{filepath.Join(wd, "sub"), filepath.Join(other, "sub")} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	p := Policy{Workdir: wd, ReadOnly: []string{filepath.Join(wd, "sub"), other, filepath.Join(other, "sub")}, Deny: []string{"**/.env"}}
	got := p.ReadDeny()
	if !slices.Contains(got, filepath.Join(other, "**/.env")) {
		t.Errorf("ReadDeny misses the grant %s: %v", other, got)
	}
	for _, g := range got {
		if strings.Contains(g, "/sub/") || slices.ContainsFunc(resolved(wd), func(w string) bool { return Within(g, w) }) {
			t.Errorf("ReadDeny repeats a pattern inside the workdir or another grant: %s", g)
		}
	}
}

// A relative glob reaches a folder above a grant only inside a granted
// folder: there srt (workdir) or ReadDeny (other grants) anchors it.
func TestOpenedDeniesFolderAboveInsideGrant(t *testing.T) {
	wd := t.TempDir()
	sub := filepath.Join(wd, ".env.d", "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	p := Policy{Workdir: wd, ReadOnly: []string{sub}, Deny: []string{"**/.env.*"}}
	if got := p.OpenedDenies(); len(got) != 1 || got[0].Grant != sub {
		t.Errorf("got %v, want %s opened", got, sub)
	}
}

// Writes: relative entries repeated only below read_write folders (srt on
// Linux would scan read-only grants twice), plus the literal opened write
// grants, a symlinked one also by its target.
func TestWriteDeny(t *testing.T) {
	wd, ro, rw := t.TempDir(), t.TempDir(), t.TempDir()
	target := filepath.Join(wd, ".env.sym")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(rw, "envlink")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	p := Policy{Workdir: wd, ReadOnly: []string{ro}, ReadWrite: []string{rw, link}, Deny: []string{"**/.env.*"}}
	got := p.WriteDeny()
	if !slices.Contains(got, filepath.Join(rw, "**/.env.*")) {
		t.Errorf("WriteDeny misses the read_write folder: %v", got)
	}
	if slices.Contains(got, filepath.Join(ro, "**/.env.*")) {
		t.Errorf("WriteDeny anchors below a read-only grant: %v", got)
	}
	if !slices.Contains(got, link) || !slices.ContainsFunc(got, func(g string) bool { return g == realPath(target) }) {
		t.Errorf("WriteDeny misses the symlinked write grant or its target %s: %v", realPath(target), got)
	}
}
