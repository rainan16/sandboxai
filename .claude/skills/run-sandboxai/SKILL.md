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
.claude/skills/run-sandboxai/smoke.sh            # build + 26 checks, ~15 s, no API cost
.claude/skills/run-sandboxai/smoke.sh --escape   # + doctor --test (45 escape tests)
.claude/skills/run-sandboxai/smoke.sh --claude   # + one real `claude -p` through the proxy (uses your login)
```

Output is `PASS/FAIL  name` lines; exit code = number of failures. It covers:
real key not in sandbox env, unlisted env stripped, proxy key injection (fake
key -> Anthropic answers 401), unlisted host blocked (the proxy's 403),
`--allow-net` host reachable, project write ok, a canary file in the real home
unreadable (with the real and with a scratch HOME), `~/.ssh` unreadable
(SKIP if missing), `~` refused as workdir, git identity from the host with
`~/.gitconfig` unreadable and no hidden-home warning, bash preset with piped stdin,
the opencode preset starting its own server (`opencode models`, SKIP if not
installed) and its refusal without local ports on macOS (F54),
`allow` add/list/rm against a scratch HOME, secret-looking `--env` refused.

Add a check for the change you made: `check NAME EXIT -- CMD`,
`contains NAME REGEX -- CMD` or `lacks NAME REGEX -- CMD`; prefix with
`scratch` to use the scratch HOME.

## Linux from the Mac (container)

Any change to `internal/backend`, `platform`, or Linux-only paths (`Grants.Linux`,
WSL, local ports) needs a Linux run. `linux/linux.sh` builds an image like CI's
`escape-linux` job (Debian bookworm, Node 24, Go 1.24, srt 0.0.83, bubblewrap,
socat, ripgrep; non-root user `node` with a fake `~/.ssh` and a `~/.gitconfig`
holding an identity and a fake credential entry), copies the repo in
(read-only mount, without `bin/`, so the host's macOS binary is untouched) and
builds there.

```bash
podman machine start                                   # if not running (Rancher Desktop's docker works too: ENGINE=docker)
.claude/skills/run-sandboxai/linux/linux.sh            # smoke.sh on Linux, ~20 s after the first image build
.claude/skills/run-sandboxai/linux/linux.sh --escape   # + doctor --test (37 escape tests on Linux)
.claude/skills/run-sandboxai/linux/linux.sh exec ./bin/sandboxai run -- env   # one command, repo built, cwd ~/sandboxai
.claude/skills/run-sandboxai/linux/linux.sh shell      # interactive bash in the container
DISTRO=arch .claude/skills/run-sandboxai/linux/linux.sh --escape    # Arch (Omarchy's base), Containerfile.arch (amd64 hosts; Apple silicon: arch.sh below)
DISTRO=fedora .claude/skills/run-sandboxai/linux/linux.sh --escape  # Fedora 45, Containerfile.fedora (CI: escape-distro)
```

- `--privileged` is required: bwrap needs user/mount/net namespaces.
- The podman VM's kernel is Fedora, not Ubuntu: **no AppArmor userns
  restriction**, so the Ubuntu 24.04+ `doctor` path (ADR 0015) is not
  exercised here; use the Ubuntu VM below.
- On a WSL2 host the container shares the WSL2 kernel: `linux.sh` masks
  its release (root bind mount, then back to `node`) so it tests plain
  Linux; WSL2 itself is tested by `smoke.sh --escape` on the host.
- Not covered: WSL2 (`/mnt` hiding, drive refusal), the claude/opencode
  presets (no login in the container). arm64 only on this Mac.
- Bump `SRT_VERSION` in all three `linux/Containerfile*` with `backend.SrtVersion`.
- On a Linux host: docker needs a running daemon and the `docker` group
  (or rootful podman); `ENGINE=docker` picks it.

## herdr resume (F14)

`herdr.sh` runs a herdr server of its own (own config dir and socket in
`/tmp/sbx-herdr.*`, every `HERDR_*` var of the calling pane dropped), so the
user's herdr session is never touched; it refuses a server with workspaces.

```bash
.claude/skills/run-sandboxai/herdr.sh   # ~1 min; needs herdr 0.9.5+ and a Claude login, no model request
```

It checks: herdr detects a plain claude (and so ignores later `claude`
holds there); a real `sandboxai run claude` shows as `sandboxai` (Linux,
held) or `claude` (macOS) with the saved resume command; a herdr restart
runs `sandboxai run claude --resume ID`, never `claude --resume`; `/exit`
releases the pane; Linux: a killed run leaves no resume command.
herdr resumes through the pane's shell, so with the sandboxai on that
shell's PATH: install the build there for a full resumed run. Run it on
macOS and Linux before a release (development guide).

## Real Ubuntu from the Mac (Lima VM)

`linux/ubuntu.sh` runs a Lima VM on the real Ubuntu kernel, with the AppArmor
restriction on, as on CI's runners. It mounts no host folders and copies the
repo in on every call. The VM is kept between calls (first run ~3 min).
`REL` picks the release (default 24.04; CI runs 24.04 and 26.04).

```bash
brew install lima                                       # once
.claude/skills/run-sandboxai/linux/ubuntu.sh exec ./bin/sandboxai doctor   # fresh VM: FAILs with srt's fix (ADR 0015)
.claude/skills/run-sandboxai/linux/ubuntu.sh userns-off # apply that fix (25.04+: also bwrap profile)
.claude/skills/run-sandboxai/linux/ubuntu.sh --escape   # smoke.sh + doctor --test (37)
REL=26.04 .claude/skills/run-sandboxai/linux/ubuntu.sh --escape
.claude/skills/run-sandboxai/linux/ubuntu.sh stop       # when done: stop all sbx-ubuntu-* VMs (~4 GB RAM each)
.claude/skills/run-sandboxai/linux/ubuntu.sh delete     # remove the VM (REL=... for others)
```

- To test the doctor message itself, `delete` and start fresh: once
  `userns-off` has run, the VM keeps the fix.
- Provisioning is keyed to `backend.SrtVersion`: a bump installs the new srt
  on the next call.

## Real Arch from the Mac (Lima VM)

`linux/arch.sh` is the same for Arch (Omarchy's base) on a real kernel, VM
`sbx-arch`, same packages as `Containerfile.arch`. The `DISTRO=arch` container
can't run on Apple silicon (official image amd64 only; amd64 emulation breaks
pacman's seccomp sandbox), and Lima's aarch64 Arch image is a 2022 third-party
build, so the VM is x86_64 under QEMU: slow (first start + provisioning
~15 min; a smoke + escape run ~4 min), but a real kernel, so bwrap/seccomp
results hold. Optional on a Mac, only when asked: CI's `escape-distro (arch)`
covers Arch on every push.

```bash
brew install qemu lima-additional-guestagents           # once, Apple silicon
.claude/skills/run-sandboxai/linux/arch.sh --escape     # smoke.sh + doctor --test
.claude/skills/run-sandboxai/linux/arch.sh stop         # when done (~4 GB RAM)
.claude/skills/run-sandboxai/linux/arch.sh delete       # remove the VM
```

## Ad-hoc runs

Always from a project folder, never from `~` (refused). Flags go before the command.

```bash
make build
SB=$PWD/bin/sandboxai
mkdir -p /tmp/sbx-proj && cd /tmp/sbx-proj
$SB run --dry-run --secret anthropic --allow-net example.com -- env   # env, srt settings JSON
$SB run -- curl -sS -o /dev/null https://example.com                 # proxy 403 (wording: see gotchas)
$SB run --allow-net example.com -- curl -sS -o /dev/null -w '%{http_code}\n' https://example.com   # 200
$SB run -- sh -c 'ls ~/.ssh'                                          # Operation not permitted
printf 'echo SANDBOX=$SANDBOX_RUNTIME\n' | $SB run bash               # interactive presets accept piped stdin
$SB run -v claude -p "Reply with exactly: SANDBOX-OK"                # -v logs "route anthropic POST /v1/messages"
HOME=/tmp/sbx-home $SB allow net example.org                         # test `allow` only with a scratch HOME
```

## Direct invocation (internals)

Most commits touch `cmd/sandboxai/` (`main.go` run, `allow.go`, `doctor.go`), `internal/policy`, `internal/backend`.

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
  here gitlab.com), printed as `sandboxai: N allow entries ...`.
  It can make a check pass for the wrong reason: saved local ports hid F54
  (OpenCode cannot start without them on macOS). The driver prints a `WARN`
  line when they are saved and SKIPs checks that need them off.
- **Never run `sandboxai allow` against the real HOME** in tests: it edits the
  user's real config, used by every run.
- **The `--dry-run` env line is not the full env.** srt adds its own proxy
  vars (`HTTPS_PROXY`, `GIT_SSH_COMMAND`, `JAVA_TOOL_OPTIONS`, `SANDBOX_RUNTIME=1`, ...)
  at runtime; run `-- env` to see the real one.
- **Blocked host = the proxy's 403**: `CONNECT tunnel failed, response 403`
  (curl 7.81, Ubuntu 22.04: `Received HTTP code 403 from proxy after CONNECT`),
  not a DNS error;
  check the 403, not curl's exit code (56 on older curl, 7 on newer, e.g.
  Ubuntu 26.04). Blocked file on macOS = `Operation not permitted`; Linux says
  `No such file or directory` for hidden paths, the same as a missing one, so
  check with a canary file that exists (as the driver does), not with `ls`.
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
