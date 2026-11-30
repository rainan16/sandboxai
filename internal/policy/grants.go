package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Read grants and the deny list (ADR 0008, F63). srt lets the more specific rule
// win on reads: a grant of a folder keeps a deny inside it, but a grant of a
// denied path itself, or of something inside it, opens it (macOS and Linux,
// srt 0.0.83). That is how a user opens one file on purpose (test keys in
// test.env); the run start names every such grant in red. Writes stay
// denied whatever is granted (OpenedWriteGrants).

// readGrants: the folders and files the sandbox may read beyond the system
// dirs, as written (symlinks unresolved).
func (p Policy) readGrants() []string {
	return slices.DeleteFunc(slices.Concat([]string{p.Workdir}, p.ReadOnly, p.ReadWrite),
		func(g string) bool { return g == "" })
}

// roots: the folders among grants, written and resolved.
func roots(grants []string) []string {
	var out []string
	for _, g := range grants {
		for _, r := range resolved(filepath.Clean(g)) {
			if fi, err := os.Stat(r); err == nil && fi.IsDir() && !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

// grantRoots: the granted folders (workdir included), written and resolved.
func (p Policy) grantRoots() []string { return roots(p.readGrants()) }

// ReadDeny is the deny list for reads. srt anchors a relative glob
// (**/.env) to its working folder, so an env file in a granted folder
// elsewhere stayed readable; each relative entry is repeated below every
// granted folder (also as resolved, for a symlinked grant).
func (p Policy) ReadDeny() []string { return p.anchored(p.grantRoots()) }

// WriteDeny is the deny list for writes: the relative entries repeated only
// below the writable grants (read_write; the workdir is srt's own folder),
// so srt on Linux does not scan read-only grants a second time. A literal
// deny-write for each read_write grant a glob deny would lose to on Linux
// (OpenedWriteGrants) comes on top.
func (p Policy) WriteDeny() []string {
	return append(p.anchored(roots(p.ReadWrite)), p.OpenedWriteGrants()...)
}

// anchored returns the deny list with each relative entry repeated below
// each of rs. A root inside another one is covered by its pattern already,
// and one inside the workdir (srt's working folder) by the relative entry
// itself; srt on Linux scans each pattern's folder at start, so no repeats.
func (p Policy) anchored(rs []string) []string {
	out := slices.Clone(p.Deny)
	var wd []string
	if p.Workdir != "" {
		wd = resolved(filepath.Clean(p.Workdir))
	}
	rs = slices.DeleteFunc(slices.Clone(rs), func(r string) bool {
		return slices.ContainsFunc(rs, func(o string) bool { return o != r && Within(r, o) }) ||
			slices.ContainsFunc(wd, func(w string) bool { return Within(r, w) })
	})
	for _, d := range p.Deny {
		if filepath.IsAbs(d) {
			continue
		}
		for _, r := range rs {
			if a := filepath.Join(r, d); !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

// OpenedWriteGrants: read_write grants that open a glob deny entry and
// exist, written and resolved (a symlinked grant blocks its target too). On
// Linux srt lets a write grant of the path itself beat a glob deny-write
// (**/.env), not a literal one (~/.ssh); macOS keeps both. The backend adds
// these as literal deny-writes, so writes stay blocked on every platform. A
// missing path is left out: srt on Linux would put /dev/null there, and its
// glob matches only files present at start anyway (G8).
func (p Policy) OpenedWriteGrants() []string {
	var out []string
	for _, o := range p.OpenedDenies() {
		if !hasWildcard(o.Deny) || !slices.Contains(p.ReadWrite, o.Grant) {
			continue
		}
		for _, c := range resolved(filepath.Clean(o.Grant)) {
			if _, err := os.Lstat(c); err == nil && !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	return out
}

// OpenedDeny is a read grant that opens a deny-list entry.
type OpenedDeny struct {
	Grant, Deny string
}

// OpenedDenies lists the read grants (workdir, read_only, read_write) that
// are a deny-list entry or lie inside one, so the agent can read what the
// deny list hides (~/.ssh, an env file). A grant of a folder that only
// contains a denied path opens nothing.
func (p Policy) OpenedDenies() []OpenedDeny {
	roots := p.grantRoots()
	denies := make([]denyEntry, len(p.Deny))
	for i, d := range p.Deny {
		denies[i] = newDenyEntry(d)
	}
	var out []OpenedDeny
	for _, g := range p.readGrants() {
		paths := resolved(filepath.Clean(g))
		for _, d := range denies {
			if slices.ContainsFunc(paths, func(c string) bool { return d.opens(c, roots, g == p.Workdir) }) {
				out = append(out, OpenedDeny{g, d.raw})
				break
			}
		}
	}
	return out
}

// denyEntry is one deny-list entry, resolved or compiled once.
type denyEntry struct {
	raw      string
	literal  []string       // no wildcard: the path, written and resolved
	re       *regexp.Regexp // wildcard
	relative bool           // relative glob (**/.env): srt anchors it to folders
}

func newDenyEntry(d string) denyEntry {
	if !hasWildcard(d) {
		return denyEntry{raw: d, literal: resolved(filepath.Clean(d))}
	}
	return denyEntry{raw: d, re: globRegexp(d), relative: !filepath.IsAbs(d)}
}

// opens reports whether a grant of path opens the entry: path is the entry
// or lies inside it, or matches its pattern. A folder above path counts only
// where the deny reaches it: an absolute pattern anywhere, a relative one
// only strictly inside a granted folder (that is where srt and ReadDeny
// anchor it); the workdir itself is never matched by a relative one.
func (d denyEntry) opens(path string, roots []string, workdir bool) bool {
	if d.re == nil {
		return slices.ContainsFunc(d.literal, func(l string) bool { return Within(path, l) })
	}
	if d.relative && workdir {
		return false
	}
	for a := path; ; a = filepath.Dir(a) {
		reached := a == path || !d.relative ||
			slices.ContainsFunc(roots, func(r string) bool { return r != a && Within(a, r) })
		if reached && d.re.MatchString(filepath.ToSlash(a)) {
			return true
		}
		if filepath.Dir(a) == a {
			return false
		}
	}
}

// globRegexp translates a deny pattern the way srt reads it: ** any number
// of folders, * and ? within one name, [...] a character class ([!...]
// negated). A relative pattern matches at any depth.
func globRegexp(glob string) *regexp.Regexp {
	g := filepath.ToSlash(glob)
	var b strings.Builder
	if !strings.HasPrefix(g, "/") {
		b.WriteString("(^|.*/)")
	} else {
		b.WriteString("^")
	}
	for i := 0; i < len(g); i++ {
		switch c := g[i]; {
		case strings.HasPrefix(g[i:], "**/"):
			b.WriteString("(.*/)?")
			i += 2
		case strings.HasPrefix(g[i:], "**"):
			b.WriteString(".*")
			i++
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		case c == '[':
			// A ] right after [ or [! is a member, not the end.
			body := i + 1
			if body < len(g) && g[body] == '!' {
				body++
			}
			if j := strings.IndexByte(g[min(body+1, len(g)):], ']'); j >= 0 {
				end := min(body+1, len(g)) + j
				class := g[body:end]
				b.WriteString("[")
				if body > i+1 {
					b.WriteString("^")
				}
				b.WriteString(strings.ReplaceAll(strings.ReplaceAll(class, `\`, `\\`), "[", `\[`))
				b.WriteString("]")
				i = end
				continue
			}
			b.WriteString(`\[`)
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return regexp.MustCompile("^" + regexp.QuoteMeta(g) + "$")
	}
	return re
}
