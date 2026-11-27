package backend

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// F57: a srt killed hard (SIGKILL after stopGrace, a crash) leaves its
// sandbox running: bwrap's --die-with-parent is tied to the `sh -c` srt
// starts it with, which outlives srt. Its mounts keep the mount-point files
// in use until the command ends, and then nobody removes them. As a child
// subreaper, sandboxai inherits those orphans and stops them after srt exits.

// prSetChildSubreaper is PR_SET_CHILD_SUBREAPER (linux/prctl.h).
const prSetChildSubreaper = 36

// becomeSubreaper makes orphans of srt's process tree children of this
// process; the returned func turns it off again.
func becomeSubreaper() func() {
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0); e != 0 {
		return func() {}
	}
	return func() { syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 0, 0) }
}

// stopOrphans kills the children of this process that srt's run left
// (selectOrphans) and reaps them, again until none is left: killing the
// outer bwrap hands its own child (bwrap as the sandbox's PID 1) to us, and
// the sandbox's mounts are gone only when all of them are. It reports
// whether the sandbox itself was left running (not only srt's socat, which a
// normal exit may leave for a moment). Other orphans that reach us while
// subreaper (a credential helper's) stay zombies until sandboxai exits:
// reaping all would take exit codes from exec.Cmd.
func stopOrphans(runtime string) bool {
	sandbox := false
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		kids := children(os.Getpid())
		pids := selectOrphans(kids, runtime)
		if len(pids) == 0 {
			break
		}
		for _, pid := range pids {
			sandbox = sandbox || containsPath(kids[pid], runtime)
			syscall.Kill(pid, syscall.SIGKILL)
		}
		for _, pid := range pids {
			// WNOHANG: a process in uninterruptible sleep (a hung 9p or FUSE
			// read) dies only when its I/O returns; the deadline bounds the wait.
			for time.Now().Before(deadline) {
				var ws syscall.WaitStatus
				if p, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil); p == pid || err != nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
	return sandbox
}

// srtSockRe: srt's per-run bridge sockets; its socat outside bwrap names
// them, but not the runtime dir.
var srtSockRe = regexp.MustCompile(`/claude-(?:http|socks)-[0-9a-f]+\.sock`)

// selectOrphans returns the children whose command line names this run's
// runtime dir (bwrap and its `sh -c`; the folder is unique to the run) or a
// srt bridge socket one of them names (srt's socat). Other children (git
// credential helpers the proxy starts, herdr) never name either.
func selectOrphans(kids map[int]string, runtime string) []int {
	markers := []string{runtime}
	for _, cmd := range kids {
		if containsPath(cmd, runtime) {
			markers = append(markers, srtSockRe.FindAllString(cmd, -1)...)
		}
	}
	var out []int
	for pid, cmd := range kids {
		for _, m := range markers {
			if containsPath(cmd, m) {
				out = append(out, pid)
				break
			}
		}
	}
	return out
}

// containsPath: p occurs in s as a whole path, not as the prefix of a
// longer name (another run's /tmp/sandboxai-run-1234 for ...-123).
func containsPath(s, p string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], p)
		if j < 0 {
			return false
		}
		end := i + j + len(p)
		if end == len(s) || strings.IndexByte(" /,:", s[end]) >= 0 {
			return true
		}
		i += j + 1
	}
}

// children returns the command lines of the live children of ppid.
func children(ppid int) map[int]string {
	out := map[int]string{}
	for pid, p := range procTable() {
		if p.ppid != ppid || p.state == "Z" {
			continue
		}
		cmd, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
		if err != nil {
			continue
		}
		out[pid] = strings.ReplaceAll(string(cmd), "\x00", " ")
	}
	return out
}

// procInfo: a process's state, parent, process group and session.
type procInfo struct {
	state           string
	ppid, pgrp, sid int
}

// procTable reads procInfo for every process in /proc.
func procTable() map[int]procInfo {
	out := map[int]procInfo{}
	stats, _ := filepath.Glob("/proc/[0-9]*/stat")
	for _, f := range stats {
		pid, err := strconv.Atoi(filepath.Base(filepath.Dir(f)))
		if p, ok := readProcInfo(f); ok && err == nil {
			out[pid] = p
		}
	}
	return out
}

// readProcInfo reads one /proc/PID/stat file.
func readProcInfo(path string) (procInfo, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return procInfo{}, false
	}
	return parseProcInfo(string(b))
}

// parseProcInfo parses /proc/PID/stat: fields 3-6 follow the command name,
// which may hold spaces and parentheses.
func parseProcInfo(s string) (procInfo, bool) {
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return procInfo{}, false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 4 {
		return procInfo{}, false
	}
	var n [3]int
	for k := range n {
		v, err := strconv.Atoi(f[k+1])
		if err != nil {
			return procInfo{}, false
		}
		n[k] = v
	}
	return procInfo{state: f[0], ppid: n[0], pgrp: n[1], sid: n[2]}, true
}
