package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/rainan16/sandboxai/internal/gitpush"
)

// fastForward proves a push is a fast-forward; a variable so tests can fake it.
var fastForward = gitpush.FastForward

// maxDrain caps the pack read and dropped before a push is refused.
const maxDrain = 2 << 30

// gitOps are the smart-HTTP endpoints below a repo path.
var gitOps = []string{"/info/refs", "/git-upload-pack", "/git-receive-pack"}

// serveGit answers a git route (gap F46). Only git's smart-HTTP endpoints
// pass. An allowed repo gets the host's git credential; a push to it is
// refused when it deletes a ref or is not a fast-forward. Another repo on
// the host may only be fetched, without a credential, and only if the host
// is on the allow list (as it could be over HTTPS anyway).
func (s *Server) serveGit(w http.ResponseWriter, r *http.Request, name, path string, rt route) {
	deny := func(why string) {
		s.log.Printf("DENY route %s %s /%s: %s", name, r.Method, path, why)
		blocked(w, why)
	}
	repo, op, ok := gitEndpoint(path)
	if !ok || strings.Contains(r.URL.EscapedPath(), "%") || r.Header.Get("Upgrade") != "" {
		deny("only git fetch and push pass the git route")
		return
	}
	push := op == "/git-receive-pack"
	switch q := r.URL.Query(); {
	case op == "/info/refs" && r.Method == http.MethodGet && len(q) == 1 && len(q["service"]) == 1 &&
		(q.Get("service") == "git-upload-pack" || q.Get("service") == "git-receive-pack"):
		push = q.Get("service") == "git-receive-pack"
	case op != "/info/refs" && r.Method == http.MethodPost && r.URL.RawQuery == "":
	default:
		deny("only git fetch and push pass the git route")
		return
	}
	spec := rt.gitHost + "/" + repo
	if !slices.Contains(rt.gitRepos, repo) {
		switch {
		case push:
			deny("git push to " + spec + " is not allowed; the user can allow it on the host with `sandboxai allow git " + spec + "`")
		case !s.allowed(rt.gitHost, "443"):
			deny(spec + " is not an allowed git repo and " + rt.gitHost + " is not on the allow list; the user can allow it with `sandboxai allow git " + spec + "`")
		default:
			s.log.Printf("route %s %s /%s (no credential: repo not allowed)", name, r.Method, path)
			s.proxyRoute(w, r, rt, path, nil)
		}
		return
	}
	if push && r.Method == http.MethodPost {
		if enc := r.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
			deny("compressed push (" + enc + ") cannot be checked")
			return
		}
		req, err := gitpush.ReadRequest(r.Body)
		switch {
		case errors.Is(err, gitpush.ErrProbe):
			// git's probe before a large push: only the flush may pass.
			if n, _ := r.Body.Read(make([]byte, 1)); n > 0 {
				deny("push cannot be checked: data after the probe")
				return
			}
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader("0000")), 4
		case err != nil:
			deny("push cannot be checked: " + err.Error())
			return
		default:
			ref, why := req.Check(func(old, new string) error { return fastForward(s.workdir, old, new) })
			if why != "" {
				s.log.Printf("DENY route %s push %s %s: %s", name, spec, ref, why)
				// Read the pack first: a handler that returns with the
				// upload unread gets its connection closed, and git then
				// shows "remote end hung up" instead of the reason.
				_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxDrain))
				// A report git understands, so the reason shows per ref.
				w.Header().Set("X-Proxy-Error", "blocked-by-sandboxai-policy")
				w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
				_, _ = w.Write(req.Report(ref, why))
				return
			}
			r.Body = readCloser{io.MultiReader(bytes.NewReader(req.Raw), r.Body), r.Body}
		}
	}
	creds, err := rt.headers()
	if err != nil {
		s.log.Printf("DENY route %s: %v", name, err)
		http.Error(w, "sandboxai proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	s.log.Printf("route %s %s /%s", name, r.Method, path)
	s.proxyRoute(w, r, rt, path, creds)
}

// gitEndpoint splits "owner/repo.git/info/refs" into "owner/repo" (lower
// case, no .git) and "/info/refs".
func gitEndpoint(path string) (repo, op string, ok bool) {
	for _, op := range gitOps {
		if repo, ok := strings.CutSuffix(path, op); ok && repo != "" {
			repo = strings.TrimSuffix(strings.ToLower(repo), ".git")
			if strings.Count(repo, "/") < 1 || slices.ContainsFunc(strings.Split(repo, "/"), func(p string) bool { return p == "" || p == "." || p == ".." }) {
				return "", "", false
			}
			return repo, op, true
		}
	}
	return "", "", false
}

// readCloser reads from r and closes c.
type readCloser struct {
	io.Reader
	c io.Closer
}

func (rc readCloser) Close() error { return rc.c.Close() }
