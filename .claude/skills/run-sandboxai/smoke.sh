#!/usr/bin/env bash
# Smoke test: build sandboxai and drive real sandboxed runs from a scratch project.
# Usage (from the repo root):
#   .claude/skills/run-sandboxai/smoke.sh            # build + core checks (~15 s, no API cost)
#   .claude/skills/run-sandboxai/smoke.sh --claude   # + one real `claude -p` via your login (costs a request)
#   .claude/skills/run-sandboxai/smoke.sh --escape   # + `doctor --test` (45 escape tests, ~12 s)
# Exit code = number of failed checks.
set -u
cd "$(dirname "$0")/../../.." || exit 1
REPO=$PWD
SB=$REPO/bin/sandboxai
WANT_CLAUDE=0 WANT_ESCAPE=0
for a in "$@"; do
	case $a in
	--claude) WANT_CLAUDE=1 ;;
	--escape) WANT_ESCAPE=1 ;;
	*) echo "unknown arg: $a" >&2; exit 2 ;;
	esac
done

# Scratch project + scratch HOME. The workdir must not be ~ or a parent of it.
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sbx-smoke.XXXXXX")
mkdir -p "$WORK/proj" "$WORK/home"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK/proj" || exit 1

fails=0
check() { # check NAME EXPECTED_EXIT -- CMD...
	local name=$1 want=$2; shift 3
	local out rc
	out=$("$@" 2>&1); rc=$?
	if [ "$rc" = "$want" ]; then
		echo "PASS  $name"
	else
		echo "FAIL  $name (exit $rc, want $want)"; echo "$out" | tail -5 | sed 's/^/      /'
		fails=$((fails + 1))
	fi
}
contains() { # contains NAME PATTERN -- CMD...  (output must match PATTERN)
	local name=$1 pat=$2; shift 3
	local out
	out=$("$@" 2>&1)
	if echo "$out" | grep -q -- "$pat"; then echo "PASS  $name"; else
		echo "FAIL  $name (no '$pat')"; echo "$out" | tail -5 | sed 's/^/      /'; fails=$((fails + 1)); fi
}
lacks() { # lacks NAME PATTERN -- CMD...  (output must not match PATTERN)
	local name=$1 pat=$2; shift 3
	local out
	out=$("$@" 2>&1)
	if echo "$out" | grep -q -- "$pat"; then
		echo "FAIL  $name (found '$pat')"; fails=$((fails + 1)); else echo "PASS  $name"; fi
}
scratch() { HOME=$WORK/home "$@"; } # scratch HOME: no saved allowances; the account's real home stays hidden

echo "== build"
(cd "$REPO" && make -s build) || { echo "FAIL  build"; exit 1; }
"$SB" version

# Saved allowances apply to every real-HOME check and can hide a bug: F54
# (OpenCode needs local ports on macOS) passed while the saved config had
# them on. Say so; checks that depend on it SKIP instead of passing.
SAVED=$HOME/.config/sandboxai/config.json
saved_ports=0 saved_strict=0
grep -Eq '"strict": *true' "$SAVED" 2>/dev/null && saved_strict=1
if grep -Eq '"allow_local_ports": *true' "$SAVED" 2>/dev/null && ! grep -Eq '"strict": *true' "$SAVED"; then
	saved_ports=1
	echo "WARN  saved local ports on in $SAVED: real-HOME runs get them too (checks that need them off SKIP)"
fi

echo "== host"
check  "doctor"                         0 -- "$SB" doctor
lacks    "doctor: no home line with real HOME" '  home  ' -- "$SB" doctor
contains "doctor: scratch HOME reported"       '  home  ' -- scratch "$SB" doctor

echo "== secrets and env (scratch HOME)"
export ANTHROPIC_API_KEY=sk-ant-smoke-fake FAKE_SECRET_TOKEN=leak-smoke-123
lacks    "real key not in sandbox env"   sk-ant-smoke-fake -- scratch "$SB" run --secret anthropic -- env
lacks    "unlisted env var stripped"     leak-smoke-123    -- scratch "$SB" run -- env
contains "placeholder key + proxy URL"   ANTHROPIC_BASE_URL=http://anthropic.sandboxai.internal -- scratch "$SB" run --secret anthropic -- env
contains "proxy injects key (401 = real API saw fake host key)" '^401$' -- scratch "$SB" run --secret anthropic -- \
	sh -c 'curl -sS -o /dev/null -w "%{http_code}\n" "$ANTHROPIC_BASE_URL/v1/models" -H "anthropic-version: 2023-06-01" -H "x-api-key: $ANTHROPIC_API_KEY"'
unset ANTHROPIC_API_KEY FAKE_SECRET_TOKEN

echo "== network (scratch HOME)"
# The proxy's 403, not curl's exit code: 56 on older curl, 7 on newer (Ubuntu 26.04).
# Wording too: "Received HTTP code 403 from proxy" (curl 7.81), "response 403" (newer).
# Without -f, a 403 from the host itself prints nothing.
contains "unlisted host blocked"         ' 403' -- scratch "$SB" run -- curl -sS -o /dev/null https://example.com
check  "--allow-net host reachable"      0  -- scratch "$SB" run --allow-net example.com -- curl -sS -o /dev/null https://example.com

# A canary in the real home: a hidden folder and a missing one look alike to
# ls (exit 1 on macOS, 2 on Linux), a canary file the sandbox can't read does not.
CANARY=$(mktemp "$HOME/.sbx-smoke-canary.XXXXXX") || exit 1
trap 'rm -rf "$WORK" "$CANARY"' EXIT
echo "smoke-canary-$$" > "$CANARY"
unreadable() { # unreadable NAME -- CMD...  (must fail without printing the canary)
	local name=$1; shift 2
	local out rc
	out=$("$@" 2>&1); rc=$?
	if [ "$rc" != 0 ] && ! echo "$out" | grep -q "smoke-canary-$$"; then echo "PASS  $name"; else
		echo "FAIL  $name (exit $rc)"; echo "$out" | tail -5 | sed 's/^/      /'; fails=$((fails + 1)); fi
}
echo "== files (real HOME: the sandbox protects \$HOME of the run)"
check      "project folder writable"         0 -- "$SB" run -- sh -c 'echo hi > ok.txt && cat ok.txt'
unreadable "home file unreadable"              -- "$SB" run -- cat "$CANARY"
if [ -d ~/.ssh ]; then
	unreadable "~/.ssh unreadable"             -- "$SB" run -- ls ~/.ssh
else echo "SKIP  ~/.ssh unreadable (no ~/.ssh)"; fi
pushd ~ >/dev/null || exit 1
check      "~ refused as workdir"            1 -- "$SB" run --dry-run -- true
popd >/dev/null || exit 1
unreadable "scratch HOME: real home file unreadable" -- scratch "$SB" run -- cat "$CANARY"

echo "== git (real HOME: identity from the host, ~/.gitconfig itself stays hidden)"
if email=$(git config --global --get user.email); then
	contains "git identity inside"           "$email" -- "$SB" run -- git config user.email
else echo "SKIP  git identity inside (no host user.email)"; fi
git init -q . # on the host: a repo, so git inside reads its ignore files
lacks    "git: no hidden-home warning"     'unable to access' -- "$SB" run -- git status
if [ -f ~/.gitconfig ]; then
	unreadable "~/.gitconfig unreadable"     -- "$SB" run -- cat ~/.gitconfig
else echo "SKIP  ~/.gitconfig unreadable (no ~/.gitconfig)"; fi
# G28: a planted commondir cannot be denied (missing at start); reported after the run.
lacks    "git: commit inside, no G28 warning" 'G28' -- "$SB" run -- sh -c 'echo c > c.txt && git add c.txt && git -c user.name=t -c user.email=t@t commit -qm c'
contains "git: planted commondir reported (G28)" 'G28.*commondir' -- "$SB" run -- sh -c 'echo ../x > .git/commondir'
rm -f .git/commondir

echo "== shell preset, commands piped on stdin (real HOME)"
contains "bash preset runs sandboxed"    SANDBOX=1 -- sh -c "printf 'echo SANDBOX=\$SANDBOX_RUNTIME\n' | '$SB' run bash"

echo "== opencode preset (real HOME: needs OpenCode installed; no API request)"
if command -v opencode >/dev/null; then
	# `models` starts OpenCode's own server (--standalone) and lists the
	# catalog: the preset starts end to end. macOS needs local ports for that
	# server (F54); Linux listens on the sandbox's own loopback (P6).
	ports=--allow-local-ports
	[ "$(uname -s)" = Linux ] && ports=
	if [ $saved_strict = 1 ]; then echo "SKIP  opencode preset starts its server (saved strict mode turns local ports off)"
	else check "opencode preset starts its server"     0 -- "$SB" run $ports opencode models; fi
	check    "opencode --version"                      0 -- "$SB" run opencode --version
	lacks    "opencode --version: no Copilot setup"    'Copilot setup failed' -- "$SB" run opencode --version
	if [ "$(uname -s)" = Linux ]; then :
	elif [ $saved_ports = 1 ]; then echo "SKIP  opencode refused without local ports (saved local ports on)"
	else contains "opencode refused without local ports (F54)" 'needs local ports (F54)' -- "$SB" run opencode models; fi
else echo "SKIP  opencode preset (opencode not installed)"; fi

echo "== saved allowances (scratch HOME only, never the real config)"
check    "allow net"                     0 -- scratch "$SB" allow net example.org
contains "allow list shows it"           example.org -- scratch "$SB" allow
check    "allow rm net"                  0 -- scratch "$SB" allow rm net example.org
check    "secret-looking --env refused"  1 -- scratch "$SB" run --dry-run --env MY_TOKEN -- true

if [ $WANT_CLAUDE = 1 ]; then
	echo "== claude preset, one real request (real HOME: needs your Claude login)"
	contains "claude -p via proxy"      SANDBOX-OK -- "$SB" run claude -p "Reply with exactly: SANDBOX-OK"
fi

if [ $WANT_ESCAPE = 1 ]; then
	echo "== escape tests"
	check  "doctor --test"               0 -- "$SB" doctor --test
fi

echo "== $fails failed"
exit $fails
