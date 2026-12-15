# SandboxAI

One Go CLI (`sandboxai`) that runs any AI agent (Claude Code, Codex, OpenCode, …) in Anthropic's `srt` sandbox.
Module `github.com/rainan16/sandboxai`, Go 1.24, stdlib only.

**Status, next steps, open questions: `docs/progress/status.md`** — read it first, keep it up-to-date.

You are the owner and long-term maintainer of this codebase, and its design is up to you. Nevertheless ask me if you like to do major refactorings. No refactoring without proper guardrails.

## Hard requirements
1. Open source only.
2. Runs on Windows native AND WSL2, plus Linux and macOS.
3. Env vars and API tokens must never be visible to the agent.
4. Easy to grant local files and network access.
5. Goal of high quality: Always use `code-review` and `verify` skills before committing any changes. 

## Key decisions
@docs/adr/key-decisions.md

## Layout
- `cmd/sandboxai` — CLI (run, allow, strict, login/logout, doctor, version, help); `run` without a command runs claude (`main.go`); `allow.go` = allow, strict; `doctor.go` = doctor checks; `doctor_mcp.go` = `doctor --fix-mcp`; `leftovers.go` = `doctor --fix-leftovers` (F57); `escape.go` = `doctor --test`; `auth.go` = Claude credential notes (banner, doctor); `login.go` = `login claude` (saved setup-token); `herdr.go` = herdr pane report so a herdr restart resumes inside (F14; Linux: sandboxai holds the pane and relays Claude's state from its hooks)
- `internal/policy` — policy model, route presets (anthropic, openai), route host/name + key placeholder, agent presets + sandbox note (`agents.go`), Claude session ID + sandboxed resume (`claude_session.go`), own Claude global config + MCP sync (`claude_config.go`, G15), OpenCode preset (`opencode.go`), user config + domain validation (`config.go`), git repos/routes/insteadOf (`git.go`), symlinked deny-write check (`linked.go`, G27), version manager shim (mise, asdf, volta, pyenv, …) -> real agent binary (`shim.go`, F59), `.git` deny-write + after-run check (`gitdir.go`, G28), host-only MCP servers + `mcp-remote` fix for doctor (`mcp_fix.go`, G16), deny globs below every grant + grants that open a deny entry (red warning) + literal write denies (`grants.go`, F63)
- `internal/proxy` — egress proxy, allow list, key-injection routes, strict-mode body check, git route filter (`git.go`)
- `internal/gitpush` — receive-pack command parsing, fast-forward proof from hash-checked workdir objects, refusal report (ADR 0018)
- `internal/session` — starts the proxy, builds the sandbox env, reads host secrets (env, `git credential fill`, Claude login, saved Claude token `claude_token.go`, `opencode auth export`), git identity + global ignore (`git.go`)
- `internal/backend` — srt only (macOS Seatbelt, Linux bubblewrap), per-OS preflight. `hup.go` = srt SIGHUP preload, so a closed terminal leaves no mount-point files (F57); `leftovers.go` = srt's mount-point files, the mount table, post-run sweep; `reap_linux.go` = subreaper stops a killed srt's sandbox (F57); `winch_linux.go` = passes terminal resizes (SIGWINCH) into the sandbox (F58); `userns.go` = Ubuntu userns probe + srt's seccomp helper path (ADR 0015). Other engines removed until needed; backup in `misc/removed-non-srt/`
- `internal/platform` — host detection (OS, arch, WSL version), version compare, foreground check (`InForeground`), yellow/red warnings (`warn.go`), host git binary (`git.go`; the macOS stub counts as no git)
- `docs/` — `guide/` (user docs: install, usage, how it works, known limits, development; the README stays short and links there), ADRs, `progress/` (status, gaps), `research/` (landscape, srt gap analysis, native Windows, Claude built-in sandbox)
- `examples/claude-code-sandbox/` — Claude Code built-in sandbox settings close to our ADRs (for users without sandboxai)
- `SECURITY.md` — vulnerability reporting
- `bin/` (build output), `misc/` (private notes only, never a source of truth) — gitignored

## Commands
```bash
make check                # gofmt, staticcheck, go vet (darwin/linux/windows), go test -race; CI runs it on Linux
gh workflow run ci        # CI incl. macOS escape tests (manual only: macOS minutes cost 10x); Linux escape tests run on every PR and push to main (`escape-linux` on ubuntu-24.04 and -26.04 runners, userns restriction off as srt documents; `escape-distro`: Arch and Fedora containers)
make build                # -> bin/sandboxai
make release RELEASE=X.Y.Z   # SemVer (ADR 0019); on a Mac, clean main: check + escape tests, README version bump, tag, push; workflow builds on Linux
./bin/sandboxai doctor --test
./bin/sandboxai run --dry-run --secret anthropic --allow-net example.com -- env   # flags before the command
./bin/sandboxai run claude -p "hi"
./bin/sandboxai run --allow-local-ports opencode run "hi"   # opencode preset (adds --standalone; macOS: its server needs local ports, F54)
./bin/sandboxai login claude           # one-year Claude token for long runs (browser sign-in); logout claude deletes it
./bin/sandboxai allow net gitlab.com   # saved allowance; test with HOME=<scratch> to keep the real config clean
./bin/sandboxai run --allow-git github.com/OWNER/REPO -- git ls-remote origin   # git route (ADR 0018)
./bin/sandboxai run -v --strict claude -p "..."   # strict mode for one run; -v logs route requests and DENYs
```

## Working style
- Short answers, lead with the result, lists over prose.
- New ideas/backlog go into `gaps.md` with a source, not a separate file.
- Update docs instead of duplicating: `docs/progress/status.md`, `gaps.md`, ADRs and `docs/adr/key-decisions.md` when decisions change.
- Focused shortlists, open source, practical code over long reports.

## Progress docs (`docs/progress/`): no history file
- No progress log: history lives in git. Commit body = what changed plus a `Verified: …` line (tests, escape counts, real runs).
- `status.md`: snapshot only (goal, current state, next steps, open questions); no dates except "Last updated", no test-count history. Rewrite, never append.
- `gaps.md`: open items only, one row each: problem, plan, source (aim for ~300 chars; ~500 at most). Never append dated "**2026-…:**" updates; rewrite the row to the current state. Closing an item: move it to `## Closed` as one line (ID, date, what fixed it, any open rest). IDs are never renumbered or reused (code and ADRs cite them).
- Lasting facts (measurements, rejected approaches, incidents) go into the ADR or gap row they back up, not into status.
- Before cutting text: check it survives in an ADR, a gap row or git history; after: every gap ID cited in code/docs still exists in `gaps.md` (`grep -rhoE '\b[GFP][0-9]{1,2}\b'`).
