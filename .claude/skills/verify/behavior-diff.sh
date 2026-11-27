#!/usr/bin/env bash
# Behaviour diff: build the binary at a git ref (default HEAD) and from the
# working tree, run the same CLI cases with both, diff the output.
# A refactoring should give no diff. Nothing is executed in a sandbox:
# every case is --dry-run, help, or a refusal.
#
#   .claude/skills/verify/behavior-diff.sh [REF]     # REF: HEAD (default), main, HEAD~1, a tag
#
# Exit 0 = identical, 1 = differences (printed as a unified diff), 2 = setup error.
set -uo pipefail

ref=${1:-HEAD}
repo=$(git rev-parse --show-toplevel) || exit 2
work=$(mktemp -d "${TMPDIR:-/tmp}/sbx-verify.XXXXXX")
trap 'git -C "$repo" worktree remove --force "$work/base-src" >/dev/null 2>&1; rm -rf "$work"' EXIT

git -C "$repo" worktree add --detach -q "$work/base-src" "$ref" || { echo "cannot check out $ref"; exit 2; }
(cd "$work/base-src" && go build -trimpath -o "$work/base" ./cmd/sandboxai) || { echo "build of $ref failed"; exit 2; }
(cd "$repo" && go build -trimpath -o "$work/new" ./cmd/sandboxai) || { echo "build of working tree failed"; exit 2; }

# Fixed project folder so paths match between the two runs.
proj="$work/proj"
mkdir -p "$proj/sub" "$work/home/repo/.git" "$work/home/repo/sub" "$work/linked/skills" "$work/linked/.claude"
ln -s ../skills "$work/linked/.claude/skills"
# A repo with what G28 denies: .git/info, a submodule git dir, a linked
# worktree's folder (git's own files written by hand; nothing runs git).
mkdir -p "$work/gitrepo/.git/info" "$work/gitrepo/.git/objects/info" "$work/gitrepo/.git/modules/sub/objects" "$work/gitrepo/.git/modules/sub/hooks" "$work/gitrepo/.git/worktrees/w"
echo 'ref: refs/heads/main' >"$work/gitrepo/.git/HEAD"
echo 'ref: refs/heads/main' >"$work/gitrepo/.git/modules/sub/HEAD"
: >"$work/gitrepo/.git/modules/sub/config"
echo '../..' >"$work/gitrepo/.git/worktrees/w/commondir"
cp -R "$work/home" "$work/home.clean" # each binary starts from this scratch HOME
# A config saved by hand (or an older release), not in normalized form.
mkdir -p "$work/hand.clean/.config/sandboxai"
echo '{"allow_net":["*.*.example.com"],"allow_git":["GitHub.com/o"]}' >"$work/hand.clean/.config/sandboxai/config.json"
real_home=$HOME
# MCP servers in ~/.claude.json: which are copied in (sync) and doctor's notes (G16).
mkdir -p "$work/mcp.clean"
cat >"$work/mcp.clean/.claude.json" <<'EOF'
{"mcpServers":{
  "clean":{"command":"npx","args":["-y","mcp-remote","https://ok.example.com/mcp","--header","Authorization: Bearer ${SBX_T}"]},
  "clean-opts":{"command":"npx","args":["mcp-remote","https://ok.example.com/sse","3334","--transport","sse-only","--debug","--header","A: Bearer ${SBX_T}"],"env":{"N":"1"}},
  "scheme-token":{"command":"npx","args":["mcp-remote","https://x.example.com/mcp","--header","X-Auth: ghp1234567890abcdefXYZ ${SBX_T}"]},
  "name-token":{"command":"npx","args":["mcp-remote","https://x.example.com/mcp","--header","X-Key-a1b2c3d4e5f6g7h8i9j0k1: ${SBX_T}"]},
  "path-key":{"command":"npx","args":["mcp-remote","https://x.example.com/mcp/AbCdEfGhIjKlMnOpQr"]},
  "query":{"command":"npx","args":["mcp-remote","https://x.example.com/sse?client=myapp","--header","A: Bearer ${SBX_T}"]},
  "not-wrapper":{"command":"node","args":["/x/my-mcp-remote-tools/index.js"]},
  "env":{"command":"my-server","env":{"TOKEN":"sk-env"}}
}}
EOF

# Each case: NAME|WHERE|ARGS. WHERE: proj (real HOME, cwd = project), home
# (cwd = real HOME), scratch (HOME = empty scratch dir, cwd = project), subrepo
# (HOME = scratch dir, cwd = subfolder of a git repo in it, F50), linked
# (HOME = scratch dir, cwd = project with .claude/skills -> ../skills, G27),
# hand (HOME = scratch dir with a hand-written config, cwd = project), mcp
# (HOME = scratch dir with MCP servers in .claude.json, cwd = project),
# gitrepo (HOME = scratch dir, cwd = repo with submodule/worktree dirs, G28). Real
# HOME on purpose for most: presets need it, and both binaries see the same
# saved allowances.
cases=(
  "help|proj|help"
  "version|proj|version"
  "allow-list|proj|allow list"
  "strict-status|proj|strict"
  "env|proj|run --dry-run -- env"
  "secret-anthropic|proj|run --dry-run --secret anthropic --allow-net example.com -- env"
  "secret-openai|proj|run --dry-run --secret openai -- env"
  "grants|proj|run --dry-run --allow-read $proj/sub --allow-write /tmp --env EDITOR -- true"
  "local-ports|proj|run --dry-run --allow-local-ports -- true"
  "git-own-global|proj|run --dry-run --env GIT_CONFIG_GLOBAL -- true"
  "strict-run|proj|run --dry-run --strict --allow-web-search -- true"
  "srt-json|proj|run --dry-run --srt -- true"
  "claude|proj|run --dry-run claude -p hi"
  "claude-default|proj|run --dry-run"
  "claude-strict|proj|run --dry-run --strict claude"
  "opencode|proj|run --dry-run opencode run hi"
  "opencode-ports|proj|run --dry-run --allow-local-ports opencode run hi"
  "opencode-strict|proj|run --dry-run --strict --allow-local-ports opencode run hi"
  "opencode-version|proj|run --dry-run opencode --version"
  "bash|proj|run --dry-run bash"
  "zsh|proj|run --dry-run zsh"
  "refuse-home-workdir|home|run --dry-run -- true"
  "refuse-root-grant|proj|run --dry-run --allow-read / -- true"
  "refuse-glob-grant|proj|run --dry-run --allow-read /*/** -- true"
  "refuse-home-grant|proj|run --dry-run --allow-write $HOME -- true"
  "refuse-deep-wildcard|proj|run --dry-run --allow-net *.*.example.com -- true"
  "net-port|proj|run --dry-run --srt --allow-net git.corp.example:8443 --allow-net *.dev.example:8080 -- true"
  "refuse-port-zero|proj|run --dry-run --allow-net example.com:0 -- true"
  "refuse-port-ipv6|proj|run --dry-run --allow-net [::1]:443 -- true"
  "refuse-secret-env|proj|run --dry-run --env GITHUB_TOKEN -- true"
  "allow-git|proj|run --dry-run --allow-git github.com/me/proj -- true"
  "refuse-git-wildcard|proj|run --dry-run --allow-git github.com/me/* -- true"
  "refuse-unknown-secret|proj|run --dry-run --secret nope -- true"
  "refuse-unknown-flag|proj|run --nope -- true"
  "unknown-command|proj|nope"
  "scratch-env|scratch|run --dry-run -- env"
  "scratch-srt-json|scratch|run --dry-run --srt -- true"
  "scratch-refuse-account-home|scratch|run --dry-run --allow-read $real_home -- true"
  "scratch-allow-list|scratch|allow list"
  "scratch-logout-claude|scratch|logout claude"
  "scratch-login-usage|scratch|login codex"
  "scratch-claude-auth-banner|scratch|run --dry-run claude -p hi"
  "subrepo-hint|subrepo|run --dry-run -- true"
  "linked-config|linked|run --dry-run -- true"
  "linked-claude-settings|linked|run --dry-run claude -p hi"
  # Write the scratch config (older binaries); last, so other cases see none.
  "scratch-allow-partly-invalid|scratch|allow net ok.example.com *.*.example.com"
  "scratch-allow-rm-unknown|scratch|allow rm net nope.example.com"
  "hand-run-bad-config|hand|run --dry-run -- true"
  "hand-allow-rm-unnormalized|hand|allow rm git GitHub.com/o"
  "mcp-sync|mcp|run --dry-run claude -p hi"
  "mcp-doctor|mcp|doctor"
  "gitrepo-srt-json|gitrepo|run --dry-run --srt -- true"
)

# Per-run values that legitimately differ between runs.
normalize() {
  sed -E \
    -e "s#$work/(base|new)#<BIN>#g" \
    -e 's#127\.0\.0\.1:[0-9]+#127.0.0.1:<PORT>#g' \
    -e 's#--session-id [0-9a-f-]{36}#--session-id <UUID>#g' \
    -e 's#opencode-notes/note-[0-9a-f]+\.md#opencode-notes/note-<ID>.md#g'
}

run_all() { # $1 = binary name (base|new); one output file per case
  local out="$work/out/$1" c name where args dir home
  mkdir -p "$out"
  rm -rf "$work/home" && cp -R "$work/home.clean" "$work/home"
  rm -rf "$work/hand" && cp -R "$work/hand.clean" "$work/hand"
  rm -rf "$work/mcp" && cp -R "$work/mcp.clean" "$work/mcp"
  for c in "${cases[@]}"; do
    IFS='|' read -r name where args <<<"$c"
    dir=$proj home=$real_home
    case $where in
      home) dir=$real_home ;;
      scratch) home=$work/home ;;
      subrepo) home=$work/home dir=$work/home/repo/sub ;;
      linked) home=$work/home dir=$work/linked ;;
      hand) home=$work/hand ;;
      mcp) home=$work/mcp ;;
      gitrepo) home=$work/home dir=$work/gitrepo ;;
    esac
    {
      echo "=== $name ($where): sandboxai $args"
      # shellcheck disable=SC2086 # word splitting of args is intended
      (cd "$dir" && set -f && HOME=$home "$work/$1" $args 2>&1)
      echo "--- exit $?"
    } | normalize >"$out/$name"
  done
}

run_all base
run_all new

if (cd "$work/out" && diff -ru base new); then
  echo "behavior-diff: ${#cases[@]} cases identical ($ref vs working tree)"
  exit 0
fi
echo "behavior-diff: differences above (base = $ref, new = working tree); changed cases:"
(cd "$work/out" && diff -rq base new | sed -E 's#^Files base/([^ ]+) .*#  \1#')
exit 1
