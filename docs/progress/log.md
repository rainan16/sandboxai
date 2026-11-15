# Progress log

Short entries: decision, result, what was verified. Details live in ADRs, `gaps.md` and git history.

## 2026-11-15 — opencode preset (ADR 0016)
- OpenCode 2.3.0 facts: ignores `*_BASE_URL`; `providers.NAME.settings.baseURL` via `OPENCODE_CONFIG_CONTENT` works (Anthropic needs `/v1`), merged over the user config (our values win, `instructions` joined); credentials live in `opencode.db`; every command attaches to a host background service unless `--standalone`.
- Preset: anthropic/openai routes (env key, else `opencode auth export` on the host); own XDG data/state/cache; host db, state and `service.json` denied (host `XDG_*` honoured); config and `~/.opencode` read-only; `--standalone` first on every command; host `models.json`; note as a per-run file (only that file granted, 7-day prune). Project `opencode.json`/`.opencode/` deny-write (nested: macOS only, F36).
- Host safety: host `opencode` calls run in `/`, 10 s limit, only for a binary outside every sandbox-writable folder (workdir, grants, preset dir, srt's `/tmp/claude` etc.; path, folder and symlink target checked), by its resolved path. Proxy: tunnels to route hosts refused; WebSocket upgrades refused in strict mode.
- Found on the way, older code: `writeClaudeConfig` wrote through a fixed temp name the agent could plant as a symlink in `~/.claude`; now `writeAtomic`.
- Doctor: OpenCode version (pre-releases ordered numerically), JSONC secret scan of the config (skips `{env:}`/`{file:}`, warns on parse failure).
- Verified: real `opencode run` reaches both APIs with stored keys (no model reply: no credit / wrong key stored); inside probes (db, service passwords hidden; config, cache, project plugins read-only); planted `./opencode` and `/tmp/claude` symlink never run on the host; escape tests macOS 43/43, Linux Docker: OpenCode tests pass (2 container-only failures, same on `main`).
- Six review rounds; open: F31–F37, G21, G22. A test script printed a Copilot OAuth token into the session transcript; user told to revoke it.

## 2026-11-15 — Blocked-request log tried and dropped (F3)
- srt blocks unlisted hosts itself and reports nothing; our proxy sees almost no denials. Partial `sandboxai blocked` built, dropped (user). Next: srt upstream request, or our proxy as the only gate (ADR needed).

## 2026-11-15 — Ubuntu 24.04+: srt's sysctl, AppArmor policy removed (ADR 0015, P9)
- No AppArmor policy works: bwrap's no_new_privs blocks the profile switch srt's helper needs (24.04: `execvp` EPERM; 26.04 experiments too). ADR 0014 superseded.
- `doctor` names srt's permanent sysctl (`/etc/sysctl.d/99-srt-userns.conf`, cost stated, srt README link); 25.04+ also disable Ubuntu's `bwrap-userns-restrict`; one command, CI runs it.
- Removed `--apparmor-install` and its helpers; kept helper pinning (`userns.go`). Verified CI: ubuntu-24.04 and 26.04 29/29; full run on `8695df3`: macOS 36/36.

## 2026-11-15 — Linux backend (srt bubblewrap path)
- `backend.Select` takes linux; preflight: kernel (WSL1 refused), arch, bubblewrap >= 0.5 + namespace probe, socat, srt/Node/ripgrep.
- WSL2: `/mnt`, `/run/WSL`, drives from `/proc/self/mounts` hidden (`policy.WSLHidden`); drives, `/mnt`, Windows profiles refused as workdir/grant; WSL2 also detected by interop markers.
- Linux differences: private localhost, all Unix sockets blocked, home writes discarded; local ports refused (P6); sandbox note has a Linux/WSL variant.
- Verified: Docker 29/29, macOS 36/36; WSL2 simulated only (P2).

## 2026-11-15 — Signals, help, README
- SIGINT is ignored only while sandboxai is the terminal's foreground (checked per signal); otherwise it stops the run. Signal stops exit 128+N unless the command chose its own code; Ctrl-C typed in the terminal exits 0 (srt, F30).
- `sandboxai help`: defaults, block messages, exit codes; `-h` everywhere; the sandbox note points to it when the binary is readable inside.
- README: "srt alone" column, usability table, `ps` is intentional (F21).

## 2026-11-15 — Local ports (F27, ADR 0013) and releases
- Opt-in `allow local-ports` / `--allow-local-ports` → srt `allowLocalBinding`; off in strict mode (`policy.LocalPortsOn`); escape probes require EPERM.
- G19 closed: per-run proxy token in srt's `parentProxy` (another run's agent could use our proxy).
- Releases: `make release` (check, escape tests, README bump, tag, push) → `release.yml` (Linux builds, checksums, pre-release on `-`). Pre-releases alpha.1–alpha.3; version-pinned README until public (P5). Conventional Commits from alpha.3.

## 2026-11-14 — CI and repo
- `ci.yml`: `make check` per push/PR; macOS escape tests manual (10x minutes). Runner `cert.pem` broke curl inside (F26): test uses `curl -k`.
- Repo pushed to github.com/rainan16/sandboxai (private).

## 2026-11-14 — Strict mode (G17, ADR 0012)
- Server-side web tools (Anthropic/OpenAI web search, web fetch, MCP connector) bypass the allow list. Strict mode (off by default) makes the proxy refuse them; `allow web-search` re-enables search; body check fails closed. Verified with a real `run --strict claude -p`.

## 2026-11-14 — Repo review: validation, signals, cleanups
- `Policy.Validate` for flags, config and policy files: no `/`, `$HOME` or parents as workdir/grant (`cd ~ && sandboxai run` made home writable); secret-looking env names refused (hard block); policy files can't drop `hide_read`.
- Ctrl-C reaches the command; SIGTERM/SIGHUP stop srt gracefully; `--dry-run` reads no secret.

## 2026-11-14 — Claude config and MCP (G15, G16, F13, F18)
- G15: the agent could plant MCP servers or trust in the host `~/.claude.json` (and legacy `~/.claude/.config.json`). Now `CLAUDE_CONFIG_DIR=~/.claude`: own config seeded once, host file hidden, `.config.json` deny-write; host-owned keys (account, caches) refreshed each run.
- MCP sync host → sandbox each run; servers with `env`/`headers` stay on the host, remote ones with `headers` go through a proxy route that adds them on the host (G16).
- Earlier fixes: atomic saves (`.claude.json.tmp.*`, F13) and the lock dir (F18), later replaced by the own config.
- Verified from inside: every write path to the host file EPERM; real `run claude -p` leaves it byte-identical.

## 2026-11-14 — Hardening (G1, G2, G5, G10, G13, G14)
- G1: home hidden from reads (`hide_read`), only workdir and grants readable.
- G2: project `.claude/settings*.json`, `hooks`, `skills`, `.mcp.json` deny-write (srt missed some).
- G5: proxy refuses private ranges. G10: policy files merge into the deny lists.
- G13: `doctor` warns on `env`/`apiKeyHelper` in Claude settings. G14: shell snapshots writable (gap).

## 2026-11-14 — Folder allow list, note, saved allowances
- Sandbox note lists hosts, writable and read-only folders, block messages and the `sandboxai allow` fixes (ADR 0011); Claude via `--append-system-prompt`. Verified: Claude calls a blocked host/folder a sandbox block and suggests the fix. F25: Claude's own permission check stays separate (user).
- `~/.config/sandboxai/config.json` via `sandboxai allow`; `*gitlab.*` impossible (srt: `*.example.com` only).
- Proxy denials: 403 `blocked by sandbox policy` + `X-Proxy-Error`.

## 2026-11-14 — srt backend and claude preset (W1–W5, W7, W11)
- srt 0.0.83 pinned; scrubbed env; generated settings (0600, hidden); credential deny list; preflight; `doctor --test`.
- Key route: fake host `NAME.sandboxai.internal` → srt proxy → our parentProxy → upstream with the host key (loopback can't chain).
- claude preset: API key or the Keychain OAuth token injected by the proxy (never inside); `~/.claude` writable except settings/hooks/skills/plugins; `allowPty: true` for the TUI. No token refresh.
- Shells: own rc/history dir, per-run `TMPDIR` (F15) and `XDG_RUNTIME_DIR` (F17). TUI fullscreen: set it on the host (F14).
- `internal/` srt-only (other backends in `misc/removed-non-srt/`); `doctor` checklist; `run` without a command runs claude; flags go before the command.

## 2026-11-14 — Plain srt on Mac, move to local development
- srt alone: workdir, deny lists and proxy work; the whole host env leaked (W1). Repo moved from claude.ai to the Mac.

## 2026-11-10 — Research + v0 CLI
- ~55 sandboxes surveyed; only srt covers all four platforms. v0 Go CLI (bwrap backend verified on Linux, proxy with key routes); since replaced by srt-only (ADRs 0001–0010).
