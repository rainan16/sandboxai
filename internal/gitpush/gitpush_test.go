package gitpush

import (
	"bytes"
	"compress/zlib"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	a = "1111111111111111111111111111111111111111"
	b = "2222222222222222222222222222222222222222"
	z = "0000000000000000000000000000000000000000"
)

func body(lines ...string) []byte {
	var buf bytes.Buffer
	for _, l := range lines {
		buf.Write(pkt(l))
	}
	buf.WriteString("0000PACK...")
	return buf.Bytes()
}

func TestReadRequest(t *testing.T) {
	in := body(a+" "+b+" refs/heads/main\x00report-status side-band-64k\n", z+" "+b+" refs/heads/new\n")
	req, err := ReadRequest(bytes.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Commands) != 2 || req.Commands[0] != (Command{a, b, "refs/heads/main"}) || req.Commands[1].Ref != "refs/heads/new" {
		t.Fatalf("commands: %+v", req.Commands)
	}
	if !req.has("side-band-64k") || !req.has("report-status") {
		t.Fatalf("caps: %v", req.Caps)
	}
	if !bytes.Equal(append(req.Raw, "PACK..."...), in) {
		t.Fatalf("raw %q", req.Raw)
	}
	// A shallow client sends its boundary first; the caps are on the first command.
	shallow, err := ReadRequest(bytes.NewReader(body("shallow "+a+"\n", a+" "+b+" refs/heads/main\x00report-status side-band-64k\n")))
	if err != nil || len(shallow.Commands) != 1 || !shallow.has("side-band-64k") {
		t.Fatalf("shallow: %+v %v", shallow, err)
	}
}

func TestReadRequestRefuses(t *testing.T) {
	for name, in := range map[string][]byte{
		"push cert":  body("push-cert\x00report-status\n", "certificate version 0.1\n"),
		"bad oid":    body("xyz " + b + " refs/heads/main\x00\n"),
		"upper hex":  body(strings.ToUpper("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") + " " + b + " refs/heads/main\n"),
		"not a ref":  body(a + " " + b + " main\n"),
		"no command": []byte("0000"),
		"truncated":  []byte("0032" + a),
		"delim":      []byte("0001"),
		"bad length": []byte("zzzz"),
	} {
		if _, err := ReadRequest(bytes.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheck(t *testing.T) {
	ffErr := func(old, new string) error { return os.ErrNotExist }
	ffOK := func(old, new string) error { return nil }
	cases := []struct {
		cmds []Command
		ff   func(string, string) error
		ref  string
	}{
		{[]Command{{a, z, "refs/heads/x"}}, ffOK, "refs/heads/x"},  // delete
		{[]Command{{a, b, "refs/heads/m"}}, ffErr, "refs/heads/m"}, // not fast-forward
		{[]Command{{a, b, "refs/heads/m"}}, ffOK, ""},              // fast-forward
		{[]Command{{z, b, "refs/heads/new"}}, ffErr, ""},           // create
		{[]Command{{z, b, "refs/tags/v1"}, {b, z, "refs/tags/v0"}}, ffOK, "refs/tags/v0"},
	}
	for i, c := range cases {
		req := &Request{Commands: c.cmds}
		if ref, _ := req.Check(c.ff); ref != c.ref {
			t.Errorf("case %d: refused %q, want %q", i, ref, c.ref)
		}
	}
}

func TestReport(t *testing.T) {
	req := &Request{Commands: []Command{{a, b, "refs/heads/m"}, {z, b, "refs/heads/n"}}, Caps: []string{"report-status", "side-band-64k"}}
	out := req.Report("refs/heads/m", "nope")
	r := bytes.NewReader(out)
	msg, _ := readPkt(r)
	if !strings.HasPrefix(string(msg), "\x02") || !strings.Contains(string(msg), "nope") {
		t.Fatalf("progress %q", msg)
	}
	data, _ := readPkt(r)
	if data[0] != 1 {
		t.Fatalf("band %q", data)
	}
	inner := bytes.NewReader(data[1:])
	var lines []string
	for {
		l, err := readPkt(inner)
		if err != nil || l == nil {
			break
		}
		lines = append(lines, string(l))
	}
	want := []string{"unpack ok\n", "ng refs/heads/m blocked by sandbox policy: nope\n"}
	if len(lines) != 3 || lines[0] != want[0] || lines[1] != want[1] || !strings.HasPrefix(lines[2], "ng refs/heads/n ") {
		t.Fatalf("report %q", lines)
	}
	if end, err := readPkt(r); end != nil || err != nil {
		t.Fatalf("no final flush: %q %v", end, err)
	}
	plain := (&Request{Commands: req.Commands}).Report("refs/heads/m", "nope")
	if !bytes.HasPrefix(plain, pkt("unpack ok\n")) || !bytes.HasSuffix(plain, []byte("0000")) {
		t.Fatalf("plain report %q", plain)
	}
}

// repo makes a git repo with main: c1 <- c2 <- c3 and side: c1 <- s1.
func repo(t *testing.T) (dir string, c map[string]string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir = t.TempDir()
	run := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(CleanEnv(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	c = map[string]string{}
	run("init", "-q", "-b", "main")
	for _, n := range []string{"c1", "c2", "c3"} {
		run("commit", "-q", "--allow-empty", "-m", n)
		c[n] = run("rev-parse", "HEAD")
	}
	run("checkout", "-q", "-b", "side", c["c1"])
	run("commit", "-q", "--allow-empty", "-m", "s1")
	c["s1"] = run("rev-parse", "HEAD")
	return dir, c
}

func TestFastForward(t *testing.T) {
	dir, c := repo(t)
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := FastForward(sub, c["c1"], c["c3"]); err != nil {
		t.Fatalf("c1 -> c3: %v", err)
	}
	if err := FastForward(dir, c["c3"], c["s1"]); err == nil || !strings.Contains(err.Error(), "not an ancestor") {
		t.Fatalf("c3 -> s1: %v", err)
	}
	if err := FastForward(dir, c["c1"], b); err == nil || !strings.Contains(err.Error(), "not in the workdir repo") {
		t.Fatalf("unknown commit: %v", err)
	}
	if err := FastForward(t.TempDir(), c["c1"], c["c3"]); err == nil {
		t.Fatal("no repo: accepted")
	}
}

// A loose object rewritten to claim another parent must not prove a
// fast-forward: git does not check it, FastForward does.
func TestFastForwardForgedObject(t *testing.T) {
	dir, c := repo(t)
	cmd := exec.Command("git", "cat-file", "commit", c["s1"])
	cmd.Dir = dir
	content, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	forged := strings.Replace(string(content), "parent "+c["c1"], "parent "+c["c3"], 1)
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write([]byte("commit " + strconv.Itoa(len(forged)) + "\x00" + forged))
	w.Close()
	path := filepath.Join(dir, ".git", "objects", c["s1"][:2], c["s1"][2:])
	os.Chmod(path, 0o600)
	if err := os.WriteFile(path, z.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FastForward(dir, c["c3"], c["s1"]); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("forged object: %v", err)
	}
}

// Replace refs in the workdir repo are never used.
func TestFastForwardIgnoresReplace(t *testing.T) {
	dir, c := repo(t)
	cmd := exec.Command("git", "replace", c["s1"], c["c3"])
	cmd.Dir = dir
	cmd.Env = append(CleanEnv(), "GIT_CONFIG_GLOBAL="+os.DevNull)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if err := FastForward(dir, c["c2"], c["s1"]); err == nil {
		t.Fatal("replace ref proved a fast-forward")
	}
}

func TestObjectsDirWorktree(t *testing.T) {
	dir, _ := repo(t)
	wt := filepath.Join(t.TempDir(), "wt")
	cmd := exec.Command("git", "worktree", "add", "-q", "--detach", wt, "main")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	got, err := objectsDir(wt)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(filepath.Join(dir, ".git", "objects"))
	if g, _ := filepath.EvalSymlinks(got); g != want {
		t.Fatalf("objects %s, want %s", got, want)
	}
}

// A missing commit (shallow clone) on one parent line does not stop the
// walk: another line may still reach old.
func TestFastForwardSkipsMissing(t *testing.T) {
	dir, c := repo(t)
	cmd := exec.Command("git", "commit-tree", c["c2"]+"^{tree}", "-p", c["s1"], "-p", c["c2"], "-m", "merge")
	cmd.Dir = dir
	cmd.Env = append(CleanEnv(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	merge := strings.TrimSpace(string(out))
	if err := os.Remove(filepath.Join(dir, ".git", "objects", c["s1"][:2], c["s1"][2:])); err != nil {
		t.Fatal(err)
	}
	if err := FastForward(dir, c["c1"], merge); err != nil {
		t.Fatalf("c1 -> merge with first parent missing: %v", err)
	}
	if err := FastForward(dir, c["c3"], merge); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("not an ancestor, history missing: %v", err)
	}
}
