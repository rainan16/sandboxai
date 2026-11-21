# SandboxAI

One Go CLI (`sandboxai`) that runs any AI agent (Claude Code, Codex, OpenCode, …) in a sandbox. 
Module `github.com/rainan16/sandboxai`, Go 1.24, stdlib only.

**Status, goal, next steps, open questions: `docs/progress/status.md`** — read it first, keep it current.

You are the owner and long-term maintainer of this codebase, and its design is up to you. Nevertheless ask me if you like todo major refactorings. No refactoring without proper guardrails.

## Hard requirements
1. Open source only.
2. Runs on Windows native AND WSL2, plus Linux and macOS.
3. Env vars and API tokens must never be visible to the agent.
4. Easy to grant local files and network access.
5. Only one isolation approaches per platform - only Anthropic srt for now.

## Key decisions
@docs/adr/key-decisions.md

## Layout
- `cmd/sandboxai` — CLI (run, allow, strict, login/logout, doctor, version); `run` without a command runs claude; `escape.go` = `doctor --test`; `auth.go` = Claude credential notes (banner, doctor); `login.go` = `login claude` (saved setup-token)
- `internal/policy` — policy model, route presets (anthropic, openai), agent presets + sandbox note (`agents.go`), OpenCode preset (`opencode.go`), user config + domain validation (`config.go`)
- `internal/proxy` — egress proxy, allow list, key-injection routes, strict-mode body check
- `internal/session` — starts the proxy, builds the sandbox env, reads host secrets (env, Claude login, saved Claude token `claude_token.go`, `opencode auth export`), git identity + global ignore (`git.go`)
- `internal/backend` — srt only (macOS Seatbelt, Linux bubblewrap), per-OS preflight. Other engines removed until needed; backup in `misc/removed-non-srt/`
- `internal/platform` — host detection (OS, arch, WSL version), version compare, foreground check (`InForeground`)
- `docs/` — ADRs, `progress/` (status, log, gaps), `research/` (landscape, srt gap analysis)
- `SECURITY.md` — vulnerability reporting
- `bin/` (build output), `misc/` (private notes only, never a source of truth) — gitignored

## Commands
```bash
make check                # gofmt, staticcheck, go vet (darwin/linux/windows), go test -race; CI runs it on Linux
gh workflow run ci        # CI incl. macOS escape tests (manual only: macOS minutes cost 10x); Linux escape tests run on every push (`escape-linux` on ubuntu-24.04 and -26.04 runners, userns restriction off as srt documents)
make build                # -> bin/sandboxai
make release RELEASE=X.Y.Z[-alpha.N]   # on a Mac, clean main: check + escape tests, README version bump, tag, push; workflow builds on Linux
./bin/sandboxai doctor --test
./bin/sandboxai run --dry-run --secret anthropic --allow-net example.com -- env   # flags before the command
./bin/sandboxai run claude -p "hi"
./bin/sandboxai run opencode run "hi"     # opencode preset (adds --standalone)
./bin/sandboxai login claude           # one-year Claude token for long runs (browser sign-in); logout claude deletes it
./bin/sandboxai allow net gitlab.com   # saved allowance; test with HOME=<scratch> to keep the real config clean
./bin/sandboxai run -v --strict claude -p "..."   # strict mode for one run; -v logs route requests and DENYs
```

## Working style
- Short answers, lead with the result, lists over prose.
- New ideas/backlog go into `gaps.md` with a source, not a separate file.
- Update docs instead of duplicating: `docs/progress/status.md`, `log.md`, `gaps.md`, ADRs and `docs/adr/key-decisions.md` when decisions change.
- Focused shortlists, open source, practical code over long reports.
