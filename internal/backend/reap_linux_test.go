package backend

import (
	"slices"
	"testing"
)

func TestParseStat(t *testing.T) {
	ppid, state, ok := parseStat("4242 (a) b (c)) S 17 4242 4242 0 -1\n")
	if !ok || ppid != 17 || state != "S" {
		t.Errorf("got %d %q %v", ppid, state, ok)
	}
	if _, _, ok := parseStat("garbage"); ok {
		t.Error("garbage parsed")
	}
}

// Only srt's leftovers of this run are stopped: bwrap and its sh name the
// run's runtime dir, srt's socat a bridge socket bwrap names (F57).
func TestSelectOrphans(t *testing.T) {
	rt := "/tmp/sandboxai-run-123"
	kids := map[int]string{
		10: "/bin/sh -c bwrap --new-session --bind /tmp/claude-http-ab12.sock /tmp/claude-http-ab12.sock --bind " + rt + " " + rt + " -- sleep 30",
		11: "socat UNIX-LISTEN:/tmp/claude-http-ab12.sock,fork TCP:localhost:3",
		12: "socat UNIX-LISTEN:/tmp/claude-http-ffff.sock,fork TCP:localhost:4", // another run's
		13: "git credential fill",
		14: "/tmp/sandboxai-run-1234/x", // another run's runtime dir only shares a prefix
	}
	got := selectOrphans(kids, rt)
	slices.Sort(got)
	if !slices.Equal(got, []int{10, 11}) {
		t.Errorf("got %v, want [10 11]", got)
	}
}
