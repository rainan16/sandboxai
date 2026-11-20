#!/usr/bin/env bash
# Smoke test: build sandboxai and drive real sandboxed runs from a scratch project.
# Usage (from the repo root):
#   .claude/skills/run-sandboxai/smoke.sh            # build + core checks (~10 s, no API cost)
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
check  "unlisted host blocked"           56 -- scratch "$SB" run -- curl -sS -o /dev/null https://example.com
check  "--allow-net host reachable"      0  -- scratch "$SB" run --allow-net example.com -- curl -sS -o /dev/null https://example.com

# A hidden path: macOS denies it (ls exit 1), Linux hides it (GNU ls exit 2, "No such file").
HID=1; [ "$(uname -s)" = Linux ] && HID=2
echo "== files (real HOME: the sandbox protects \$HOME of the run)"
check  "project folder writable"         0 -- "$SB" run -- sh -c 'echo hi > ok.txt && cat ok.txt'
check  "~/.ssh unreadable"               $HID -- "$SB" run -- sh -c 'ls ~/.ssh'
check  "rest of home hidden"             $HID -- "$SB" run -- sh -c 'ls ~/Documents || ls ~/.config'
(cd ~ && check "~ refused as workdir"    1 -- "$SB" run --dry-run -- true)
REAL_HOME=$HOME
check  "scratch HOME: real ~/.ssh unreadable" $HID -- scratch "$SB" run -- ls "$REAL_HOME/.ssh"

echo "== shell preset, commands piped on stdin (real HOME)"
contains "bash preset runs sandboxed"    SANDBOX=1 -- sh -c "printf 'echo SANDBOX=\$SANDBOX_RUNTIME\n' | '$SB' run bash"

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
