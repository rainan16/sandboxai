package proxy

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rainan16/sandboxai/internal/policy"
)

const (
	oidA = "1111111111111111111111111111111111111111"
	oidB = "2222222222222222222222222222222222222222"
	oid0 = "0000000000000000000000000000000000000000"
)

func pktLine(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// gitProxy is a proxy with a git route for github.com/me/proj; upstream
// records what reached the git host.
func gitProxy(t *testing.T, allow ...string) (*Server, *[]string) {
	t.Helper()
	var got []string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.RequestURI()+" auth="+r.Header.Get("Authorization")+" body="+string(b))
		io.WriteString(w, "ok")
	}))
	t.Cleanup(up.Close)

	pol := policy.Default(t.TempDir())
	pol.Network.AllowDomains = allow
	pol.Network.GitRepos = []string{"github.com/me/proj"}
	pol.AddGitRoutes()
	pol.Network.Routes[0].Upstream = up.URL
	srv, err := New(pol, func(r policy.Route) (map[string]string, error) {
		return map[string]string{r.Header: r.Prefix + "dXNlcjpwYXNz"}, nil
	}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	srv.routeRT = up.Client().Transport
	return srv, &got
}

func gitReq(srv *Server, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://"+policy.RouteHost("git-github-com")+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Basic agent-made-up")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	return w
}

func TestGitRouteAllowedRepo(t *testing.T) {
	srv, got := gitProxy(t)
	for _, p := range []string{"/me/proj.git/info/refs?service=git-upload-pack", "/Me/Proj/info/refs?service=git-receive-pack"} {
		if w := gitReq(srv, "GET", p, ""); w.Code != 200 {
			t.Fatalf("%s: %d %s", p, w.Code, w.Body)
		}
	}
	if w := gitReq(srv, "POST", "/me/proj.git/git-upload-pack", "want"); w.Code != 200 {
		t.Fatalf("fetch: %d", w.Code)
	}
	for _, g := range *got {
		if !strings.Contains(g, "auth=Basic dXNlcjpwYXNz") {
			t.Fatalf("credential not set by the proxy: %s", g)
		}
	}
}

func TestGitRouteRefuses(t *testing.T) {
	srv, got := gitProxy(t)
	for _, c := range []struct{ method, path string }{
		{"GET", "/me/proj"},                                       // web page
		{"GET", "/me/proj/info/refs"},                             // dumb HTTP
		{"GET", "/me/proj/info/refs?service=git-upload-pack&x=1"}, // extra query
		{"GET", "/me/proj/info/refs?service=a&service=git-upload-pack"},
		{"POST", "/me/proj/info/refs?service=git-upload-pack"},
		{"POST", "/me/proj/git-upload-pack?service=x"},
		{"GET", "/me/proj/git-upload-pack"},
		{"POST", "/me/proj%2Fx/git-upload-pack"},
		{"POST", "/me/../proj/git-upload-pack"},
		{"GET", "/api/v3/user/info/refs?service=git-upload-pack"}, // another repo, host not allowed
		{"GET", "/other/repo/info/refs?service=git-receive-pack"}, // push to another repo
		{"POST", "/other/repo/git-receive-pack"},
	} {
		w := gitReq(srv, c.method, c.path, "")
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "blocked by sandbox policy") {
			t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	if len(*got) != 0 {
		t.Fatalf("reached upstream: %q", *got)
	}
}

// Another repo on an allowed host: fetch passes, without the credential.
func TestGitRouteOtherRepoFetch(t *testing.T) {
	srv, got := gitProxy(t, "github.com")
	if w := gitReq(srv, "GET", "/other/repo/info/refs?service=git-upload-pack", ""); w.Code != 200 {
		t.Fatalf("fetch: %d %s", w.Code, w.Body)
	}
	if len(*got) != 1 || !strings.Contains((*got)[0], "auth= ") {
		t.Fatalf("upstream got %q", *got)
	}
	if w := gitReq(srv, "POST", "/other/repo/git-receive-pack", ""); w.Code != http.StatusForbidden {
		t.Fatalf("push to other repo: %d", w.Code)
	}
}

func TestGitRoutePush(t *testing.T) {
	srv, got := gitProxy(t)
	var ffCalls []string
	old := fastForward
	fastForward = func(dir, o, n string) error {
		ffCalls = append(ffCalls, o+".."+n)
		if o == oidB {
			return errors.New("not an ancestor")
		}
		return nil
	}
	defer func() { fastForward = old }()
	caps := "\x00report-status side-band-64k\n"

	// Fast-forward: the whole body reaches the server unchanged.
	body := pktLine(oidA+" "+oidB+" refs/heads/main"+caps) + "0000PACKDATA"
	if w := gitReq(srv, "POST", "/me/proj.git/git-receive-pack", body); w.Code != 200 {
		t.Fatalf("ff push: %d %s", w.Code, w.Body)
	}
	if len(*got) != 1 || !strings.HasSuffix((*got)[0], "body="+body) || len(ffCalls) != 1 {
		t.Fatalf("upstream got %q, ff %q", *got, ffCalls)
	}

	for name, body := range map[string]string{
		"not fast-forward": pktLine(oidB+" "+oidA+" refs/heads/main"+caps) + "0000PACK",
		"delete":           pktLine(oidA+" "+oid0+" refs/heads/old"+caps) + "0000",
	} {
		w := gitReq(srv, "POST", "/me/proj/git-receive-pack", body)
		if w.Code != 200 || w.Header().Get("Content-Type") != "application/x-git-receive-pack-result" ||
			!strings.Contains(w.Body.String(), "ng refs/heads/") || !strings.Contains(w.Body.String(), "blocked by sandbox policy") {
			t.Errorf("%s: %d %q", name, w.Code, w.Body)
		}
	}
	if w := gitReq(srv, "POST", "/me/proj/git-receive-pack", "garbage"); w.Code != http.StatusForbidden {
		t.Errorf("unparsable push: %d", w.Code)
	}
	// git's probe before a large push: a lone flush passes, nothing after it.
	if w := gitReq(srv, "POST", "/me/proj/git-receive-pack", "0000PACK"); w.Code != http.StatusForbidden {
		t.Errorf("probe with data after it: %d", w.Code)
	}
	if len(*got) != 1 {
		t.Fatalf("refused pushes reached upstream: %q", *got)
	}
	if w := gitReq(srv, "POST", "/me/proj/git-receive-pack", "0000"); w.Code != 200 || !strings.HasSuffix((*got)[1], "body=0000") {
		t.Fatalf("probe: %d %q", w.Code, *got)
	}
}

// End to end with real git: client -> proxy -> git http-backend on a local
// bare repo. A fast-forward push lands; a force push and a branch deletion
// are refused with the reason shown by git, and the server refs stay put.
func TestGitRouteRealGit(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	root, work := t.TempDir(), t.TempDir()
	env := []string{"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "HOME=" + work,
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t", "PATH=" + os.Getenv("PATH")}
	run := func(dir string, extra []string, args ...string) (string, error) {
		cmd := exec.Command(git, args...)
		cmd.Dir, cmd.Env = dir, append(slices.Clone(env), extra...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	must := func(dir string, args ...string) string {
		t.Helper()
		out, err := run(dir, nil, args...)
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(out)
	}
	bare := filepath.Join(root, "me", "proj.git")
	must(root, "init", "-q", "--bare", "-b", "main", bare)
	must(bare, "config", "http.receivepack", "true")

	backend := &cgi.Handler{Path: git, Args: []string{"http-backend"},
		Env: append(slices.Clone(env), "GIT_PROJECT_ROOT="+root, "GIT_HTTP_EXPORT_ALL=1")}
	var posts []int64 // body sizes of receive-pack POSTs at the server
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// net/http/cgi refuses chunked bodies (git sends large pushes
		// chunked; real git hosts take them): buffer them here.
		b, _ := io.ReadAll(r.Body)
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
		r.TransferEncoding = nil
		if strings.HasSuffix(r.URL.Path, "/git-receive-pack") {
			posts = append(posts, r.ContentLength)
		}
		backend.ServeHTTP(w, r)
	}))
	defer up.Close()

	repo := filepath.Join(work, "proj")
	pol := policy.Default(repo)
	pol.Network.GitRepos = []string{"github.com/me/proj"}
	pol.AddGitRoutes()
	pol.Network.Routes[0].Upstream = up.URL
	srv, err := New(pol, func(r policy.Route) (map[string]string, error) {
		return map[string]string{r.Header: r.Prefix + "dTpw"}, nil
	}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	srv.routeRT = up.Client().Transport
	px := httptest.NewServer(srv)
	defer px.Close()
	proxyEnv := append(policy.GitInsteadOf(pol.Network.Routes), "http_proxy="+px.URL)

	must(work, "init", "-q", "-b", "main", repo)
	must(repo, "remote", "add", "origin", "https://github.com/me/proj.git") // rewritten to the route
	for _, m := range []string{"c1", "c2"} {
		must(repo, "commit", "-q", "--allow-empty", "-m", m)
	}
	push := func(args ...string) (string, error) {
		return run(repo, proxyEnv, append([]string{"push", "origin"}, args...)...)
	}
	if out, err := push("main", "main:feature"); err != nil {
		t.Fatalf("fast-forward push: %v\n%s", err, out)
	}
	c2 := must(repo, "rev-parse", "HEAD")
	must(repo, "commit", "-q", "--allow-empty", "-m", "c3")
	if out, err := push("main"); err != nil {
		t.Fatalf("second push: %v\n%s", err, out)
	}
	c3 := must(repo, "rev-parse", "HEAD")

	must(repo, "reset", "-q", "--hard", c2)
	must(repo, "commit", "-q", "--allow-empty", "-m", "rewrite")
	for name, args := range map[string][]string{"force push": {"--force", "main"}, "delete": {":feature"}} {
		out, err := push(args...)
		if err == nil || !strings.Contains(out, "blocked by sandbox policy") || !strings.Contains(out, "remote rejected") {
			t.Errorf("%s: err %v\n%s", name, err, out)
		}
	}
	if got := must(bare, "rev-parse", "main", "feature"); got != c3+"\n"+c2 {
		t.Fatalf("server refs changed: %s", got)
	}

	// Over http.postBuffer (1 MiB) git sends a probe POST ("0000") before
	// the chunked push; both must pass. A refused large push still shows
	// the reason, not a broken connection.
	big := make([]byte, 3<<20) // random: the pack stays over 1 MiB
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	must(repo, "checkout", "-q", "-B", "main", c3)
	if err := os.WriteFile(filepath.Join(repo, "big.bin"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	must(repo, "add", "big.bin")
	must(repo, "commit", "-q", "-m", "big")
	posts = nil
	if out, err := push("main"); err != nil {
		t.Fatalf("large fast-forward push: %v\n%s", err, out)
	}
	if len(posts) != 2 || posts[0] != 4 || posts[1] < 1<<20 {
		t.Fatalf("want probe (4 bytes) then the push (over 1 MiB) at the server, got sizes %v", posts)
	}
	must(repo, "reset", "-q", "--hard", c2)
	if err := os.WriteFile(filepath.Join(repo, "big2.bin"), append(big, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	must(repo, "add", "big2.bin")
	must(repo, "commit", "-q", "-m", "big rewrite")
	if out, err := push("--force", "main"); err == nil || !strings.Contains(out, "remote rejected") {
		t.Fatalf("large force push: err %v\n%s", err, out)
	}

	// A shallow clone (agents often clone with --depth 1) can push too.
	shallow := filepath.Join(work, "shallow")
	if out, err := run(work, proxyEnv, "clone", "-q", "--depth", "1", "https://github.com/me/proj.git", shallow); err != nil {
		t.Fatalf("shallow clone: %v\n%s", err, out)
	}
	must(shallow, "commit", "-q", "--allow-empty", "-m", "from shallow")
	srv.workdir = shallow
	if out, err := run(shallow, proxyEnv, "push", "origin", "main"); err != nil {
		t.Fatalf("push from shallow clone: %v\n%s", err, out)
	}
	if got, want := must(bare, "rev-parse", "main"), must(shallow, "rev-parse", "HEAD"); got != want {
		t.Fatalf("server main %s, want %s", got, want)
	}
}

// GitLab redirects a repo URL without ".git" to an absolute URL on its own
// host; the redirect must stay on the route (filter and credential).
func TestRouteRedirectStaysOnRoute(t *testing.T) {
	up, _ := url.Parse("https://gitlab.com")
	upReq, _ := url.Parse("https://gitlab.com/g/r/info/refs?service=git-upload-pack")
	sub, _ := url.Parse("https://example.com/api")
	subReq, _ := url.Parse("https://example.com/api/v1/messages")
	rh := policy.RouteHost("git-gitlab-com")
	for _, c := range []struct {
		loc     string
		req, up *url.URL
		want    string
	}{
		{"https://gitlab.com/g/sub/r.git/info/refs?service=git-upload-pack", upReq, up, "http://" + rh + "/g/sub/r.git/info/refs?service=git-upload-pack"},
		{"https://GitLab.com/g/r.git/info/refs", upReq, up, "http://" + rh + "/g/r.git/info/refs"},
		{"https://evil.com/g/r.git/info/refs", upReq, up, "https://evil.com/g/r.git/info/refs"},
		{"//evil.com/x", upReq, up, "//evil.com/x"},
		{"https://gitlab.com:443/g/r.git/info/refs", upReq, up, "http://" + rh + "/g/r.git/info/refs"},
		{"https://gitlab.com:8443/g/r.git/info/refs", upReq, up, "https://gitlab.com:8443/g/r.git/info/refs"},
		{"https://gitlab.com/g%2Fx/r%20s.git/info/refs", upReq, up, "http://" + rh + "/g%2Fx/r%20s.git/info/refs"},
		{"http://gitlab.com/g/r", upReq, up, "http://gitlab.com/g/r"},
		{"https://gitlab.com", upReq, up, "http://" + rh + "/"},
		{"/g/r.git/info/refs", upReq, up, "http://" + rh + "/g/r.git/info/refs"},
		{"refs?x=1", upReq, up, "http://" + rh + "/g/r/info/refs?x=1"},
		// Upstream with a base path (no git route has one).
		{"https://example.com/api/v1/x", subReq, sub, "http://" + rh + "/v1/x"},
		{"https://example.com/api", subReq, sub, "http://" + rh + "/"},
		{"/api/v1/x", subReq, sub, "http://" + rh + "/v1/x"},
		{"/v1/x", subReq, sub, "https://example.com/v1/x"},
		{"https://example.com/apix", subReq, sub, "https://example.com/apix"},
		{"https://example.com/other", subReq, sub, "https://example.com/other"},
	} {
		if got := routeLocation(c.loc, c.req, c.up, rh); got != c.want {
			t.Errorf("routeLocation(%q) = %q, want %q", c.loc, got, c.want)
		}
	}
}

func TestGitRouteRedirectThroughProxy(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+"/me/proj.git/info/refs?service=git-upload-pack", http.StatusMovedPermanently)
	}))
	t.Cleanup(up.Close)
	pol := policy.Default(t.TempDir())
	pol.Network.GitRepos = []string{"github.com/me/proj"}
	pol.AddGitRoutes()
	pol.Network.Routes[0].Upstream = up.URL
	srv, err := New(pol, func(r policy.Route) (map[string]string, error) {
		return map[string]string{r.Header: r.Prefix + "dXNlcjpwYXNz"}, nil
	}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	srv.routeRT = up.Client().Transport
	w := gitReq(srv, "GET", "/me/proj/info/refs?service=git-upload-pack", "")
	want := "http://" + policy.RouteHost("git-github-com") + "/me/proj.git/info/refs?service=git-upload-pack"
	if w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != want {
		t.Fatalf("got %d Location %q, want 301 %q", w.Code, w.Header().Get("Location"), want)
	}
}
