package backend

import (
	"slices"
	"testing"
)

func TestParseProcInfo(t *testing.T) {
	p, ok := parseProcInfo("4242 (a) b (c)) S 17 4240 4200 0 -1\n")
	if !ok || p != (procInfo{state: "S", ppid: 17, pgrp: 4240, sid: 4200}) {
		t.Errorf("got %+v %v", p, ok)
	}
	for _, s := range []string{"garbage", "1 (x) S 1 2"} {
		if _, ok := parseProcInfo(s); ok {
			t.Errorf("%q parsed", s)
		}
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
