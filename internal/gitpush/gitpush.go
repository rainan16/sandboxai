// Package gitpush checks git pushes that pass the proxy's git route (gap
// F46): it reads the ref update commands at the start of a smart-HTTP
// receive-pack request, proves a branch update is a fast-forward from the
// workdir repo's objects, and writes the report git shows for a refused push.
package gitpush

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rainan16/sandboxai/internal/platform"
)

// Command is one ref update: Old is the value the client saw on the server
// (the server refuses the update if the ref moved since), New the value to
// set. All zeros: the ref is created (Old) or deleted (New).
type Command struct{ Old, New, Ref string }

// Request is the start of a receive-pack request body.
type Request struct {
	Commands []Command
	Caps     []string
	// Raw holds the bytes read, to be sent on before the rest of the body.
	Raw []byte
}

// ErrProbe: the body is a lone flush packet. git sends it before a push
// larger than http.postBuffer to check that the server takes the request
// (remote-curl probe_rpc); it updates nothing.
var ErrProbe = errors.New("probe request without ref updates")

// maxCommands caps the ref updates in one push.
const maxCommands = 1000

// ReadRequest reads the pkt-line command list up to its flush packet. It
// fails closed on anything it does not know: push certificates, protocol v2
// delimiters, malformed lines.
func ReadRequest(r io.Reader) (*Request, error) {
	var raw bytes.Buffer
	req := &Request{}
	for first := true; ; {
		line, err := readPkt(io.TeeReader(r, &raw))
		if err != nil {
			return nil, err
		}
		if line == nil { // flush
			break
		}
		s := strings.TrimSuffix(string(line), "\n")
		if strings.HasPrefix(s, "shallow ") && first {
			continue // a shallow client's boundary, sent before the commands
		}
		if first {
			// The capabilities ride on the first command.
			first = false
			s0, caps, _ := strings.Cut(s, "\x00")
			s, req.Caps = s0, strings.Fields(caps)
		}
		if strings.HasPrefix(s, "push-cert") {
			return nil, errors.New("signed pushes (push certificates) cannot be checked")
		}
		f := strings.Split(s, " ")
		if len(f) != 3 || !isOID(f[0]) || len(f[1]) != len(f[0]) || !isOID(f[1]) || !strings.HasPrefix(f[2], "refs/") {
			return nil, fmt.Errorf("unexpected push command %q", s)
		}
		req.Commands = append(req.Commands, Command{f[0], f[1], f[2]})
		if len(req.Commands) > maxCommands {
			return nil, fmt.Errorf("more than %d ref updates in one push", maxCommands)
		}
	}
	if len(req.Commands) == 0 {
		if raw.String() == "0000" {
			return nil, ErrProbe
		}
		return nil, errors.New("push without ref updates")
	}
	req.Raw = raw.Bytes()
	return req, nil
}

// readPkt reads one pkt-line; nil means a flush packet.
func readPkt(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("read push commands: %w", err)
	}
	n, err := strconv.ParseUint(string(hdr[:]), 16, 16)
	if err != nil {
		return nil, fmt.Errorf("bad pkt-line length %q", hdr)
	}
	switch {
	case n == 0:
		return nil, nil
	case n < 4 || n > 65520:
		return nil, fmt.Errorf("unexpected pkt-line length %d", n)
	}
	buf := make([]byte, n-4)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("read push commands: %w", err)
	}
	return buf, nil
}

func isOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

func zero(oid string) bool { return strings.Trim(oid, "0") == "" }

// Check returns why the push is refused, or "": a deleted ref, or an update
// that is not a fast-forward according to fastForward(old, new). New refs
// pass: nothing on the server is lost.
func (req *Request) Check(fastForward func(old, new string) error) (ref, why string) {
	for _, c := range req.Commands {
		switch {
		case zero(c.New):
			return c.Ref, "deleting a branch or tag is not allowed from the sandbox"
		case zero(c.Old) || c.Old == c.New:
		default:
			if err := fastForward(c.Old, c.New); err != nil {
				return c.Ref, "only fast-forward pushes are allowed from the sandbox (" + err.Error() + ")"
			}
		}
	}
	return "", ""
}

// Report is the receive-pack response for a refused push: every ref is
// rejected (none was updated), with why on the refused one. git prints it
// as "! [remote rejected] REF (why)", and the side-band message as
// "remote: ...".
func (req *Request) Report(ref, why string) []byte {
	var rep bytes.Buffer
	rep.Write(pkt("unpack ok\n"))
	for _, c := range req.Commands {
		msg := "not updated: another ref in this push was refused by sandbox policy"
		if c.Ref == ref {
			msg = "blocked by sandbox policy: " + why
		}
		rep.Write(pkt("ng " + c.Ref + " " + msg + "\n"))
	}
	rep.WriteString("0000")
	if !req.has("side-band-64k") && !req.has("side-band") {
		return rep.Bytes()
	}
	max := 65515 // side-band-64k payload per packet
	if !req.has("side-band-64k") {
		max = 995
	}
	var out bytes.Buffer
	out.Write(pkt("\x02sandboxai: blocked by sandbox policy (deliberate): " + ref + ": " + why + "\n"))
	for b := rep.Bytes(); len(b) > 0; {
		n := min(len(b), max)
		out.Write(pkt("\x01" + string(b[:n])))
		b = b[n:]
	}
	out.WriteString("0000")
	return out.Bytes()
}

func (req *Request) has(capability string) bool {
	for _, c := range req.Caps {
		if c == capability {
			return true
		}
	}
	return false
}

func pkt(s string) []byte { return []byte(fmt.Sprintf("%04x%s", len(s)+4, s)) }

// maxWalk caps the commits FastForward reads before giving up.
const maxWalk = 200000

// FastForward returns nil if commit old is an ancestor of commit new in the
// git repo at or above dir, as an error the reason it cannot show that.
//
// The repo is the agent's to write, so its config and refs are never used:
// git reads only its objects, through a throwaway repo that lists them as
// alternates (no replace refs, grafts, hooks or lazy fetch), and every
// commit read is hashed again here, since git does not check a loose
// object's content against its name. The pushed pack is checked by the
// server, so commits that hash right are the ones it gets.
func FastForward(dir, old, new string) error {
	objects, err := objectsDir(dir)
	if err != nil {
		return err
	}
	git, err := platform.HostGit()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "sandboxai-gitcheck-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := bareRepo(tmp, objects, len(new) == 64); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, git, "cat-file", "--batch")
	cmd.Env = append(CleanEnv(), "GIT_DIR="+tmp, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_NO_REPLACE_OBJECTS=1", "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0")
	cmd.Dir = tmp
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { in.Close(); _ = cmd.Wait() }()
	out := bufio.NewReader(outPipe)
	queue, seen := []string{new}, map[string]bool{new: true}
	missing := 0
	for len(queue) > 0 {
		if len(seen) > maxWalk {
			return fmt.Errorf("history too long to check (over %d commits)", maxWalk)
		}
		oid := queue[0]
		queue = queue[1:]
		parents, err := readCommit(in, out, oid)
		if errors.Is(err, errMissing) && oid != new {
			// Past a shallow boundary: another parent line may still reach old.
			missing++
			continue
		}
		if err != nil {
			return err
		}
		for _, p := range parents {
			if p == old {
				return nil
			}
			if !seen[p] {
				seen[p] = true
				queue = append(queue, p)
			}
		}
	}
	if missing > 0 {
		return fmt.Errorf("%.12s is not an ancestor of %.12s as far as the workdir repo's history goes (%d commits missing: shallow clone?)", old, new, missing)
	}
	return fmt.Errorf("%.12s is not an ancestor of %.12s", old, new)
}

// errMissing: the object is not in the workdir repo.
var errMissing = errors.New("not in the workdir repo")

// readCommit asks cat-file for oid, checks its hash and returns its parents.
func readCommit(in io.Writer, out *bufio.Reader, oid string) ([]string, error) {
	if _, err := io.WriteString(in, oid+"\n"); err != nil {
		return nil, err
	}
	hdr, err := out.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("read commit %.12s: %w", oid, err)
	}
	f := strings.Fields(hdr)
	if len(f) == 2 && f[1] == "missing" {
		return nil, fmt.Errorf("commit %.12s %w (push from the repo in the project folder)", oid, errMissing)
	}
	if len(f) != 3 || f[0] != oid {
		return nil, fmt.Errorf("unexpected git cat-file output %q", strings.TrimSpace(hdr))
	}
	size, err := strconv.Atoi(f[2])
	if err != nil || size < 0 || size > 64<<20 {
		return nil, fmt.Errorf("unexpected object size %q", f[2])
	}
	body := make([]byte, size+1) // content and a newline
	if _, err := io.ReadFull(out, body); err != nil {
		return nil, err
	}
	body = body[:size]
	if f[1] != "commit" {
		return nil, fmt.Errorf("%.12s is a %s, not a commit", oid, f[1])
	}
	var h hash.Hash = sha1.New()
	if len(oid) == 64 {
		h = sha256.New()
	}
	fmt.Fprintf(h, "commit %d\x00", size)
	h.Write(body)
	if hex.EncodeToString(h.Sum(nil)) != oid {
		return nil, fmt.Errorf("object %.12s in the workdir repo does not match its name", oid)
	}
	var parents []string
	for _, line := range strings.Split(string(body), "\n") {
		if line == "" {
			break // end of the commit header
		}
		if p, ok := strings.CutPrefix(line, "parent "); ok {
			parents = append(parents, p)
		}
	}
	return parents, nil
}

// objectsDir finds the object store of the repo at or above dir: .git is a
// folder, or a file naming it (worktree, submodule); a worktree's objects
// are in the common dir.
func objectsDir(dir string) (string, error) {
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		gd := filepath.Join(d, ".git")
		fi, err := os.Stat(gd)
		if err == nil && fi.Mode().IsRegular() {
			b, err := os.ReadFile(gd)
			if err != nil {
				return "", err
			}
			p, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: ")
			if !ok {
				return "", fmt.Errorf("%s: not a gitdir file", gd)
			}
			gd = abs(d, p)
		} else if err != nil || !fi.IsDir() {
			if filepath.Dir(d) == d {
				return "", errors.New("the project folder is not in a git repo")
			}
			continue
		}
		if b, err := os.ReadFile(filepath.Join(gd, "commondir")); err == nil {
			gd = abs(gd, strings.TrimSpace(string(b)))
		}
		return filepath.Join(gd, "objects"), nil
	}
}

func abs(base, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(base, p)
}

// bareRepo writes a minimal bare repo at dir that borrows objects.
func bareRepo(dir, objects string, sha256 bool) error {
	cfg := "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
	if sha256 {
		cfg = "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
	}
	for _, d := range []string{"objects/info", "refs"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return err
		}
	}
	for name, content := range map[string]string{
		"HEAD":                    "ref: refs/heads/main\n",
		"config":                  cfg,
		"objects/info/alternates": objects + "\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// CleanEnv is the host environment without GIT_* variables, which could
// point git at other repos or config.
func CleanEnv() []string {
	var out []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(e), "GIT_") {
			out = append(out, e)
		}
	}
	return out
}
