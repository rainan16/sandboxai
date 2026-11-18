# SandboxAI

One Go CLI (`sandboxai`) that runs any AI agent (Claude Code, Codex, OpenCode, …) in a sandbox. 
Module `github.com/rainan16/sandboxai`, Go 1.24, stdlib only.

**Status, goal, next steps, open questions: `docs/progress/status.md`** — read it first, keep it current.

## Hard requirements
1. Open source only.
2. Runs on Windows native AND WSL2, plus Linux and macOS.
3. Env vars and API tokens must never be visible to the agent.
4. Easy to grant local files and network access.
5. Only one isolation approaches per platform - only Anthropic srt for now.

## Key decisions (docs/adr/)
- Single Go binary, no daemon (0002); srt (Node) + ripgrep are runtime dependencies for now.
- Fail closed, reject WSL1 (0004). Never run unsandboxed.
- Secrets stay on host; our proxy injects keys on routes; env allow list (0005). Under srt our proxy is srt's `parentProxy`, with a per-run token (only in srt's settings file) so no other local process can use it.
- No TLS interception (0007).
- srt is the OS-level engine, unbundled for now (0010).
- The engine is Anthropic srt on macOS and Linux/WSL2 (Node + ripgrep at runtime; Linux also bubblewrap + socat). WSL1 refused; WSL2 hides `/mnt`, `/run/WSL` and all drive mounts (`policy.WSLHidden` in `Default`) and refuses drives/Windows profiles as paths; local ports refused on Linux (srt ignores them there, gaps P6); the sandbox note has a Linux variant (`Grants.Linux`).
- One validation (`Policy.Validate`) for flags, saved config and policy files: no `/`, `$HOME` or parents as workdir/grants (WSL2: no drive, `/mnt` or Windows profile), `*.example.com` at most, no secret-looking env or `set_env` names (hard block, no override).
- Saved allowances live only in user-global `~/.config/sandboxai/config.json` (add-only, agent can't read it); never auto-load repo config (0009, G10).
- Strict mode (0012, default off): proxy refuses model API requests with server-side web tools (web search/fetch, MCP connector); `allow web-search` re-enables search; local ports off.
- Local ports (0013, opt-in, default off): `--allow-local-ports` / `allow local-ports` → srt `allowLocalBinding` (listen anywhere, connect to localhost on any port; no narrower option in srt). Strict mode turns it off (`Policy.LocalPorts`). Linux: refused (srt's own localhost per sandbox).
- Ubuntu 24.04+ (0015, supersedes 0014): no AppArmor policy works (bwrap's no_new_privs blocks any profile switch that would give srt's helper capabilities); `doctor` names srt's documented fix, the permanent sysctl in `/etc/sysctl.d/`, with its cost and a link to srt's README (not a sandboxai issue); on 25.04+ plus Ubuntu's bwrap profile disabled (`bwrap-userns-restrict`, protects nothing then). One command; CI runs it.
- OpenCode preset (0016): own XDG data/state/cache in `~/.local/state/sandboxai/opencode` (host `opencode.db` holds all credentials: hidden); anthropic/openai keys from host env or `opencode auth export` (route source `opencode-auth`); baseURLs + sandbox note via `OPENCODE_CONFIG_CONTENT`; `--standalone` on every command (host background service = outside the sandbox); project `opencode.json`/`.opencode/` deny-write; GitHub Copilot: placeholder login imported inside the sandbox (never by the host binary), proxy adds the host login's token and API; optional route (a bad login only drops Copilot).
- Blocked hosts/folders: network errors and `EPERM` can't explain themselves (no TLS interception), so presets hand the agent the sandbox note, `policy.SandboxNote` (hosts, folders, block messages, local ports/strict state, `sandboxai allow` fix, `sandboxai help` pointer if the binary is readable inside), via `Agent.Instruct`; Claude: `--append-system-prompt`, plus, interactive only, which settings files are read-only inside (lasting changes on the host); OpenCode: `instructions` file; shells and `-- CMD`: none (0011).

## Layout
- `cmd/sandboxai` — CLI (run, allow, strict, doctor, version); `run` without a command runs claude; `escape.go` = `doctor --test`
- `internal/policy` — policy model, route presets (anthropic, openai), agent presets + sandbox note (`agents.go`), OpenCode preset (`opencode.go`), user config + domain validation (`config.go`)
- `internal/proxy` — egress proxy, allow list, key-injection routes, strict-mode body check
- `internal/session` — starts the proxy, builds the sandbox env, reads host secrets (env, Claude login, `opencode auth export`)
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
./bin/sandboxai allow net gitlab.com   # saved allowance; test with HOME=<scratch> to keep the real config clean
./bin/sandboxai run -v --strict claude -p "..."   # strict mode for one run; -v logs route requests and DENYs
```

## Working style
- Short answers, lead with the result, lists over prose.
- New ideas/backlog go into `gaps.md` with a source, not a separate file.
- Update docs instead of duplicating: `docs/progress/status.md`, `log.md`, `gaps.md`, and ADRs when decisions change.
- Focused shortlists, open source, practical code over long reports.
