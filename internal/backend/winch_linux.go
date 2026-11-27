package backend

import (
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
)

// F58: srt starts bwrap with --new-session, so the sandboxed command has no
// controlling terminal and the kernel never sends it SIGWINCH. A resized
// terminal (a herdr tab switch) then leaves Claude's TUI drawn at the old
// width until something else redraws it. sandboxai, in the terminal's
// foreground process group with srt, still gets SIGWINCH and passes it on
// to the process group of the session bwrap creates, which stands in for
// the terminal's foreground group; the new size itself is already on the
// terminal, which the command reads with TIOCGWINSZ.

// forwardWinch passes SIGWINCH on to the sandbox below the process started
// reports (srt) until stop runs; stop may run more than once.
func forwardWinch() (started func(pid int), stop func()) {
	var root atomic.Int64
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-ch:
				if r := int(root.Load()); r > 0 {
					for _, g := range winchTargets(r, procTable()) {
						// Still that session's leader: its pid was not reused
						// since the snapshot.
						if p, ok := readProcInfo(filepath.Join("/proc", strconv.Itoa(g), "stat")); ok && p.sid == g {
							syscall.Kill(-g, syscall.SIGWINCH)
						}
					}
				}
			case <-done:
				return
			}
		}
	}()
	var once sync.Once
	return func(pid int) { root.Store(int64(pid)) },
		func() { once.Do(func() { signal.Stop(ch); close(done) }) }
}

// winchTargets returns the session leaders where root's process tree first
// leaves root's session: the session bwrap --new-session starts. Sessions
// created further down (a daemon's setsid inside the sandbox) are not
// chosen: no terminal would signal them, and daemons such as nginx treat
// SIGWINCH as "stop the workers".
func winchTargets(root int, procs map[int]procInfo) []int {
	r, ok := procs[root]
	if !ok {
		return nil
	}
	kids := map[int][]int{}
	for pid, p := range procs {
		kids[p.ppid] = append(kids[p.ppid], pid)
	}
	var out []int
	for queue := kids[root]; len(queue) > 0; queue = queue[1:] {
		pid := queue[0]
		if p := procs[pid]; p.sid != r.sid {
			if p.sid == pid {
				out = append(out, pid)
			}
			continue
		}
		queue = append(queue, kids[pid]...)
	}
	return out
}
