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
	stats, _ := filepath.Glob("/proc/[0-9]*/stat")
	for _, f := range stats {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		parent, state, ok := parseStat(string(b))
		if !ok || parent != ppid || state == "Z" {
			continue
		}
		pid, _ := strconv.Atoi(filepath.Base(filepath.Dir(f)))
		cmd, err := os.ReadFile(filepath.Join(filepath.Dir(f), "cmdline"))
		if err != nil {
			continue
		}
		out[pid] = strings.ReplaceAll(string(cmd), "\x00", " ")
	}
	return out
}

// parseStat returns the parent pid and state of /proc/PID/stat; the command
// name (2nd field, in parentheses) may hold spaces and parentheses.
func parseStat(s string) (ppid int, state string, ok bool) {
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, "", false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 2 {
		return 0, "", false
	}
	ppid, err := strconv.Atoi(f[1])
	return ppid, f[0], err == nil
}
