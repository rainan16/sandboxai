package backend

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// srtHupJS is loaded into srt (Node) on Linux with NODE_OPTIONS. bubblewrap
// leaves an empty read-only file on the host for each missing deny-write
// path (~/.claude/keybindings.json, .bashrc, ...); srt removes them when it
// exits normally or on SIGTERM, but SIGHUP (a closed terminal or pane) kills
// Node before its exit handler runs, and srt never removes an existing file
// later. The host agent then reads the empty files (F57). The preload turns
// SIGHUP into srt's own SIGTERM handling and gives the command the
// environment it would have had without it.
const srtHupJS = `'use strict';
const o = process.env.` + hupOrigEnv + `;
if (o === undefined) delete process.env.NODE_OPTIONS; else process.env.NODE_OPTIONS = o;
delete process.env.` + hupOrigEnv + `;
process.on('SIGHUP', () => process.kill(process.pid, 'SIGTERM'));
`

// hupOrigEnv holds a NODE_OPTIONS the policy passes through, for the preload to restore.
const hupOrigEnv = "SANDBOXAI_SRT_NODE_OPTIONS"

// hupPreload writes srtHupJS to dir (hidden from the sandbox) and returns the
// variables that load it into srt. env is the command's environment
// (sandboxEnv): its NODE_OPTIONS, if any, is kept after ours and restored.
func hupPreload(dir string, env []string) ([]string, error) {
	path := filepath.Join(dir, "srt-hup.cjs")
	if err := os.WriteFile(path, []byte(srtHupJS), 0o600); err != nil {
		return nil, err
	}
	// NODE_OPTIONS takes double-quoted values with backslash escapes.
	q := `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(path) + `"`
	opts := "--require " + q
	var out []string
	for i := len(env) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(env[i], "NODE_OPTIONS="); ok {
			opts += " " + v
			out = append(out, hupOrigEnv+"="+v)
			break
		}
	}
	return append(out, "NODE_OPTIONS="+opts), nil
}

// srtIsNode: `srt` on PATH is a Node script (npm's link to its cli.js). Only
// then is the preload added: a wrapper or bundled srt would not run it, and
// the command would inherit a NODE_OPTIONS whose file is hidden inside, which
// stops every Node program there.
func srtIsNode() bool {
	bin, err := exec.LookPath("srt")
	if err != nil {
		return false
	}
	f, err := os.Open(bin)
	if err != nil {
		return false
	}
	defer f.Close()
	line, _ := bufio.NewReader(f).ReadString('\n')
	shebang, ok := strings.CutPrefix(line, "#!")
	fields := strings.Fields(shebang)
	return ok && len(fields) > 0 && filepath.Base(fields[len(fields)-1]) == "node"
}
