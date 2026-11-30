#!/usr/bin/env bash
# herdr resume end to end (F14) against a real herdr, in a herdr server of its
# own: own config dir and socket, so the user's herdr session is never touched
# (all HERDR_* vars of a calling herdr pane are dropped).
# Usage (from the repo root; needs herdr 0.9.5+ and a Claude login):
#   .claude/skills/run-sandboxai/herdr.sh
# A real interactive `sandboxai run claude` starts in a pane; no message is
# sent, so no model request. Exit code = number of failed checks.
set -u
cd "$(dirname "$0")/../../.." || exit 1
REPO=$PWD
command -v herdr >/dev/null || { echo "herdr not installed" >&2; exit 2; }
make -s build || exit 2

# A short folder: the socket path must fit sun_path (~108 bytes).
D=$(mktemp -d /tmp/sbx-herdr.XXXX)
# This build first on PATH: herdr resumes with the sandboxai it finds there.
H() { env -u HERDR_ENV -u HERDR_PANE_ID -u HERDR_TAB_ID -u HERDR_WORKSPACE_ID -u HERDR_BIN_PATH \
	PATH="$REPO/bin:$PATH" XDG_CONFIG_HOME="$D/cfg" HERDR_SOCKET_PATH="$D/h.sock" herdr "$@"; }
start() {
	(cd "$D" && H server >>"$D/server.out" 2>&1 &)
	for _ in $(seq 40); do [ -S "$D/h.sock" ] && H workspace list >/dev/null 2>&1 && return 0; sleep 0.25; done
	echo "herdr server did not start:" >&2; tail -5 "$D/server.out" >&2; return 1
}
stop() {
	H server stop >/dev/null 2>&1
	for _ in $(seq 40); do [ -S "$D/h.sock" ] || return 0; sleep 0.25; done
}
trap 'stop; rm -rf "$D"' EXIT
mkdir -p "$D/cfg" "$D/bin"
start || exit 2
# Guard: a fresh server has no workspaces; anything else is not ours.
[ "$(H workspace list | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["result"]["workspaces"]))')" = 0 ] ||
	{ echo "not an empty herdr server: refusing" >&2; exit 2; }

if [ "$(uname -s)" = Linux ]; then label=sandboxai; else label=claude; fi
P=w1:p1
fails=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; [ $# -gt 1 ] && echo "      $2"; fails=$((fails + 1)); }
# pane FIELD: agent / agent_status of the pane.
pane() { H pane get "$P" 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin)['result']['pane'].get('$1'))" 2>/dev/null; }
# fg: the pane's foreground command lines, one per line.
fg() { H pane process-info --pane "$P" 2>/dev/null | python3 -c 'import json,sys;[print(p["cmdline"] or p["name"]) for p in json.load(sys.stdin)["result"]["process_info"]["foreground_processes"]]' 2>/dev/null; }
# saved: the resume command herdr wrote to its session file (it saves every few seconds).
saved() {
	python3 - "$D/cfg/herdr/session.json" <<'EOF'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
def walk(o):
    if isinstance(o, dict):
        r = o.get("agent_resume")
        if r:
            print(r["source"], r["agent"], " ".join(r["argv"]))
        for v in o.values():
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)
walk(d)
EOF
}
# Conditions for wait_for (run in this shell: they see $D).
is_agent() { [ "$(pane agent)" = "$1" ]; }
saved_has() { saved | grep -q "$1"; }
fg_has() { fg | grep -q "$1"; }
# wait_for SECONDS CMD...: until CMD succeeds.
wait_for() { local n=$(($1 * 4)); shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.25; done; return 1; }

# The pane's shell may rebuild PATH (rc files, version managers): runs start
# this build by path.
H workspace create --cwd "$REPO" --label sbx >/dev/null || exit 2
sleep 1

# 1. An unsandboxed claude herdr saw exit in this pane (a script named
# claude): herdr then ignores a hold labelled claude (recent_agent_process_exit).
printf '#!/bin/sh\nsleep 3\n' >"$D/bin/claude"
chmod +x "$D/bin/claude"
H pane run "$P" "$D/bin/claude" >/dev/null
if wait_for 5 is_agent claude; then pass "herdr detects a plain claude"; else fail "herdr detects a plain claude" "agent: $(pane agent)"; fi
wait_for 8 is_agent None

# 2. A real sandboxed claude: held (Linux) or seen (macOS), resume command saved.
H pane run "$P" "$REPO/bin/sandboxai run claude" >/dev/null
if wait_for 30 is_agent "$label"; then pass "pane shows agent $label"; else fail "pane shows agent $label" "agent: $(pane agent)"; fi
if wait_for 15 saved_has "^sandboxai $label sandboxai run claude --resume [0-9a-f-]\{36\}$"; then
	pass "herdr saved the sandboxed resume command"
else
	fail "herdr saved the sandboxed resume command" "saved: $(saved)"
fi
id=$(saved | grep -o '[0-9a-f-]\{36\}$')
# Linux: herdr cannot see Claude; Claude's SessionStart hook writes idle,
# sandboxai passes it on (herdrRelay). macOS: herdr reads it from the screen.
is_status() { [ "$(pane agent_status)" = "$1" ]; }
if wait_for 20 is_status idle; then pass "pane shows Claude's state (idle)"; else fail "pane shows Claude's state (idle)" "status: $(pane agent_status)"; fi

# 3. herdr restart: the pane comes back as sandboxai --resume ID, not claude --resume.
stop
start || exit 2
if [ -n "$id" ] && wait_for 20 fg_has "^sandboxai run claude --resume $id"; then
	pass "herdr restart resumes inside the sandbox"
else
	fail "herdr restart resumes inside the sandbox" "foreground: $(fg | tr '\n' ' ')"
fi
if fg | grep -q '^claude --resume'; then fail "herdr's own claude --resume did not run"; else pass "herdr's own claude --resume did not run"; fi

# herdr types the resume command into the pane's shell, so it runs the
# sandboxai on that shell's PATH (rc files, version managers), maybe not this
# build. Steps 4-5 start this build by path, after a reset (the resumed run
# may have been another sandboxai; "No conversation found" is expected: the
# session has no messages).
wait_for 20 fg_has '^bash$\|^zsh$\|^fish$\|^sh$'
H pane release-agent "$P" --source sandboxai --agent "$label" >/dev/null 2>&1
sleep 6

# 4. A clean exit (/exit, code 0) releases the pane: nothing to resume.
H pane run "$P" "$REPO/bin/sandboxai run claude" >/dev/null
if wait_for 30 is_agent "$label"; then
	sleep 3
	H pane send-text "$P" "/exit" >/dev/null
	H pane send-keys "$P" Enter >/dev/null
fi
if wait_for 20 is_agent None; then pass "exit releases the pane"; else fail "exit releases the pane" "agent: $(pane agent)"; fi
sleep 6
if [ -z "$(saved)" ]; then pass "no resume command left after exit"; else fail "no resume command left after exit" "saved: $(saved)"; fi

# 5. Linux: a killed run leaves no resume command (herdr drops the hold
# once the pane is back at its shell).
if [ "$label" = sandboxai ]; then
	wait_for 10 fg_has '^bash$\|^zsh$\|^fish$\|^sh$'
	# In a scratch project: a killed srt leaves its mount-point files in the
	# workdir (F57, `doctor --fix-leftovers`); $D goes at the end.
	mkdir -p "$D/proj"
	H pane run "$P" "cd $D/proj && $REPO/bin/sandboxai run claude" >/dev/null
	wait_for 30 saved_has 'sandboxai run claude --resume'
	# Only the sandboxai in this test pane, never one in the user's panes.
	pid=$(H pane process-info --pane "$P" | python3 -c 'import json,sys;[print(p["pid"]) for p in json.load(sys.stdin)["result"]["process_info"]["foreground_processes"] if p["name"]=="sandboxai"]' | head -1)
	# Its srt, bwrap and claude lose their reaper (sandboxai) with it: noted
	# here, killed after the check.
	kids() { local c; for c in $(pgrep -P "$1"); do echo "$c"; kids "$c"; done; }
	orphans=""
	if [ -n "$pid" ]; then orphans=$(kids "$pid"); kill -KILL "$pid"; fi
	sleep 8
	if [ -n "$pid" ] && [ -z "$(saved)" ] && [ "$(pane agent)" = None ]; then pass "killed run: herdr drops the hold"; else fail "killed run: herdr drops the hold" "pid ${pid:-none}, agent $(pane agent), saved: $(saved)"; fi
	# shellcheck disable=SC2086 # one PID per word
	[ -n "$orphans" ] && kill -KILL $orphans 2>/dev/null
fi

echo "== $fails failed"
exit "$fails"
