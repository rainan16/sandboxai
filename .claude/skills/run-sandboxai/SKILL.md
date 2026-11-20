---
name: run-sandboxai
description: Build, run, smoke-test and drive the sandboxai CLI for real (sandboxed runs, secret hiding, network/file blocks, claude/bash presets, allow, doctor, escape tests), on macOS or on Linux in a local container. Use when asked to run, start, build, test, try out or verify sandboxai, or to confirm a change works in the real binary, not just unit tests, or to test Linux behaviour from a Mac.
---

# Run sandboxai

`sandboxai` is a Go CLI that wraps a command (or an agent preset: claude,
opencode, bash/zsh) in Anthropic srt plus a host-side egress proxy. There is no
GUI; the driver is **`.claude/skills/run-sandboxai/smoke.sh`**: it builds the
binary and drives real sandboxed runs from a scratch project, checking exit
codes and output. Paths here are relative to the repo root.

Verified on macOS (arm64, srt 0.0.83, Node 24, ripgrep 15) and on Linux in a
container on that Mac (see "Linux from the Mac"). WSL2 not run from this skill.

## Prerequisites

- Go (go.mod says 1.24), `srt` (`npm i -g @anthropic-ai/sandbox-runtime`), Node >= 22.12, ripgrep, curl.
- `staticcheck` in `$(go env GOPATH)/bin` for `make check`.
- Optional: `claude` logged in (for `--claude`), `opencode`.

```bash
./bin/sandboxai doctor     # after the build below; every "requirements" line must say ok
```

## Run (agent path): the smoke driver

```bash
.claude/skills/run-sandboxai/smoke.sh            # build + 20 checks, ~10 s, no API cost
.claude/skills/run-sandboxai/smoke.sh --escape   # + doctor --test (45 escape tests)
.claude/skills/run-sandboxai/smoke.sh --claude   # + one real `claude -p` through the proxy (uses your login)
```

Output is `PASS/FAIL  name` lines; exit code = number of failures. It covers:
real key not in sandbox env, unlisted env stripped, proxy key injection (fake
key -> Anthropic answers 401), unlisted host blocked (curl exit 56, 403 from
the proxy), `--allow-net` host reachable, project write ok, `~/.ssh` and the
rest of home unreadable, `~` refused as workdir, bash preset with piped stdin,
`allow` add/list/rm against a scratch HOME, real `~/.ssh` hidden with a scratch HOME,
secret-looking `--env` refused.

Add a check for the change you made: `check NAME EXIT -- CMD`,
`contains NAME REGEX -- CMD` or `lacks NAME REGEX -- CMD`; prefix with
`scratch` to use the scratch HOME.

## Linux from the Mac (container)

Any change to `internal/backend`, `platform`, or Linux-only paths (`Grants.Linux`,
WSL, local ports) needs a Linux run. `linux/linux.sh` builds an image like CI's
`escape-linux` job (Debian bookworm, Node 24, Go 1.24, srt 0.0.83, bubblewrap,
socat, ripgrep; non-root user `node` with a fake `~/.ssh`), copies the repo in
(read-only mount, without `bin/`, so the host's macOS binary is untouched) and
builds there.

```bash
podman machine start                                   # if not running (Rancher Desktop's docker works too: ENGINE=docker)
.claude/skills/run-sandboxai/linux/linux.sh            # smoke.sh on Linux, ~20 s after the first image build
.claude/skills/run-sandboxai/linux/linux.sh --escape   # + doctor --test (37 escape tests on Linux)
.claude/skills/run-sandboxai/linux/linux.sh exec ./bin/sandboxai run -- env   # one command, repo built, cwd ~/sandboxai
.claude/skills/run-sandboxai/linux/linux.sh shell      # interactive bash in the container
```

- `--privileged` is required: bwrap needs user/mount/net namespaces.
- The podman VM's kernel is Fedora, not Ubuntu: **no AppArmor userns
  restriction**, so the Ubuntu 24.04+ `doctor` path (ADR 0015) is not
  exercised here; CI's `escape-linux` (ubuntu-24.04/26.04) covers it.
- Not covered: WSL2 (`/mnt` hiding, drive refusal), the claude/opencode
  presets (no login in the container). arm64 only on this Mac.
- Bump `SRT_VERSION` in `linux/Containerfile` with `backend.SrtVersion`.

## Ad-hoc runs

Always from a project folder, never from `~` (refused). Flags go before the command.

```bash
make build
SB=$PWD/bin/sandboxai
mkdir -p /tmp/sbx-proj && cd /tmp/sbx-proj
$SB run --dry-run --secret anthropic --allow-net example.com -- env   # env, srt settings JSON
$SB run -- curl -sS -o /dev/null https://example.com                 # exit 56: CONNECT tunnel failed, 403
$SB run --allow-net example.com -- curl -sS -o /dev/null -w '%{http_code}\n' https://example.com   # 200
$SB run -- sh -c 'ls ~/.ssh'                                          # Operation not permitted
printf 'echo SANDBOX=$SANDBOX_RUNTIME\n' | $SB run bash               # interactive presets accept piped stdin
$SB run -v claude -p "Reply with exactly: SANDBOX-OK"                # -v logs "route anthropic POST /v1/messages"
HOME=/tmp/sbx-home $SB allow net example.org                         # test `allow` only with a scratch HOME
```

## Direct invocation (internals)

Most commits touch `cmd/sandboxai/main.go`, `internal/policy`, `internal/backend`.

```bash
go test ./internal/policy -run SandboxNote -v
go test ./internal/policy -list .
make check      # gofmt, staticcheck + go vet for darwin/linux/windows, go test -race (~4 s cached)
```

## Run (human path)

`./bin/sandboxai run` in a project folder starts interactive claude in the
sandbox. Needs a TTY.

## Gotchas

- **A scratch HOME changes config, not protection.** Saved allowances and
  agent state follow `$HOME`; the account's real home (from the OS user
  database) stays hidden either way (since 2026-11-20; before, a scratch HOME
  left the real `~/.ssh` readable). The driver checks this (`scratch HOME:
  real ~/.ssh unreadable`). So: use a scratch HOME only for `allow`, env,
  network and system tools (`curl`, `sh`). Run presets and anything installed
  under your home (`~/.local/bin`, `~/.bun/bin`, nvm) with the real HOME:
  with a scratch HOME they fail with `Operation not permitted` (a preset's own
  binary is still opened), the claude preset finds no login (`no Claude Code
  login found on the host`), and `doctor --test` skips its 2 scratch-HOME tests.
- **Real HOME pulls in the user's saved allowances** (`~/.config/sandboxai/config.json`,
  here gitlab.com + local ports), printed as `sandboxai: N allow entries ...`.
  It can make a "blocked" check pass for the wrong reason, e.g. localhost.
- **Never run `sandboxai allow` against the real HOME** in tests: it edits the
  user's real config, used by every run.
- **The `--dry-run` env line is not the full env.** srt adds its own proxy
  vars (`HTTPS_PROXY`, `GIT_SSH_COMMAND`, `JAVA_TOOL_OPTIONS`, `SANDBOX_RUNTIME=1`, ...)
  at runtime; run `-- env` to see the real one.
- **Blocked host = curl exit 56** (`CONNECT tunnel failed, response 403`), not
  a DNS error. Blocked file on macOS = exit 1 with `Operation not permitted`;
  Linux says `No such file or directory` for hidden paths (GNU `ls` exit 2;
  the driver picks the code per OS), so check exit codes.
- **No tmux on this Mac.** Interactive presets (`bash`, `zsh`) still run fine
  with commands piped on stdin; that is how the driver tests them.
- **Flags after the command go to the command:** `sandboxai run claude --dry-run`
  runs claude with `--dry-run`.
- `.claude/` is untracked and holds `settings.local.json`; commit only the
  `skills/` folder.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `workdir /Users/... is writable inside, and it is the whole disk or contains your home directory` | Run from a project folder, not `~` or `/`. |
| `~/.ssh` readable inside a scratch-HOME run | Binary older than 2026-11-20: `make build`. |
| `tmux not found` | Pipe commands into the preset's stdin instead. |
| `podman is not running` / `Cannot connect to Podman` | `podman machine start`; if `machine list` says "Currently starting" for a long time, `podman machine stop` first. |
