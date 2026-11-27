package backend

import (
	"slices"
	"testing"
)

// SIGWINCH goes only to the session bwrap starts below srt: not to srt's
// own session, a daemon's setsid inside the sandbox, or anything outside
// srt's tree (F58).
func TestWinchTargets(t *testing.T) {
	procs := map[int]procInfo{
		100: {ppid: 1, pgrp: 100, sid: 50},    // sandboxai
		101: {ppid: 100, pgrp: 100, sid: 50},  // srt
		102: {ppid: 101, pgrp: 100, sid: 50},  // outer bwrap
		103: {ppid: 102, pgrp: 103, sid: 103}, // bwrap --new-session
		104: {ppid: 103, pgrp: 103, sid: 103}, // claude
		105: {ppid: 104, pgrp: 105, sid: 105}, // daemon inside (setsid)
		106: {ppid: 100, pgrp: 106, sid: 106}, // host credential daemon reparented to sandboxai
		200: {ppid: 1, pgrp: 200, sid: 200},   // another run's sandbox
	}
	if got := winchTargets(101, procs); !slices.Equal(got, []int{103}) {
		t.Errorf("got %v, want [103]", got)
	}
	if got := winchTargets(999, procs); got != nil {
		t.Errorf("unknown root: got %v", got)
	}
}
