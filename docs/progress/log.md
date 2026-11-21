# Progress log

Short entries: decision, result, what was verified. Details live in ADRs, `gaps.md` and git history.

## 2026-11-21 — Wildcards in grants refused (G26)
- srt reads `* ? [ ]` in grant paths as a glob; `ValidatePath` did not, so `--allow-read '~/*'` (written out) passed as "a folder below home" and opened all of home for reading (G1 undone; reproduced with a real run). Now refused for workdir (own message, e.g. a folder named `proj [old]`), flags, `allow` and policy files.
- Verified: unit test (`~/*`, `~/**`, `~*`, `/*`, `/*/**`, `?`, sets, bracket workdir); re-review: no critical/major; smoke + `doctor --test` macOS, Debian container, Ubuntu 24.04/26.04: 0 failed; real run and `allow read '/Users/*'` refused; behaviour diff: only the new `refuse-glob-grant` case changed besides the 8 known ones; `make check`.

## 2026-11-21 — Symlinked workdir/grant checked resolved (G25)
- `ValidatePath` checks a path as written and with symlinks resolved (homes resolved too): a workdir or grant that links to `~`, a parent of it or `/` is refused. Not an escape before (EPERM), now a clear refusal.
- Verified: unit test (links to home, parent, `/`, HOME given as a link; link below home and missing path accepted; fails without the fix); `make check`; real `run` from a link to `~` and `--allow-write` of it refused; behaviour diff unchanged (same 8 intended cases); smoke + `doctor --test` macOS, Debian container, Ubuntu 24.04/26.04: 0 failed.

## 2026-11-21 — No extra layers, no telemetry (ADR 0017)
- Trail-Code (context layer for coding agents) evaluated and rejected: small repo, duplicate context store, telemetry on by default, writes `~/.claude/settings.json`. Decision: no extra layers without a new ADR, no telemetry in sandboxai or its tools/deps.

## 2026-11-21 — `sandboxai login claude` (F48)
- No manual token step: `login claude` runs `claude setup-token` on the host (user-started; empty temp dir; binary in a sandbox-writable folder refused), reads the token from its output (escape codes stripped, last match; hidden paste prompt only if none is found), shows it masked, saves it with its creation date in `~/.config/sandboxai/claude-token.json` (0600, rename; config folder deny-listed). Order: API key > env `CLAUDE_CODE_OAUTH_TOKEN` > saved token > login (route source `claude-saved-token`, expired after a year → run refused with the fix). Banner/`doctor`: valid until, warning 30 days before; dry run reads no token. `logout claude` deletes it. Login hints now name `sandboxai login claude`.
- Output format checked with one real `claude setup-token | tee` run by the user (token on one line, works through a pipe).
- Verified: unit tests (parsing the real output shape, masking, 0600 save/load/damaged/expired, order, deny list covers the file, login/logout with a fake `claude`, paste fallback, writable binary refused, no token inside); `make check`; `doctor --test` 46/46 (new: config folder canary unreadable); real `run claude -p` with a saved token file (the login's access token, never printed): banner, reply; `logout` removed it.
- Review (subagent): 1 major fixed (login ignored saved write grants when checking the `claude` binary; test added). Minor fixed: echo restored on Ctrl-C at the paste prompt, token masked even when split across writes, escape codes replaced by a space and at least 80 characters after the prefix (a glued or wrapped token is not saved; paste instead), expired/damaged messages name `logout`, fsync before rename. Documented: earlier workdirs on PATH (gaps F48).
- Final review (whole diff): 1 major fixed: `SandboxWritable` counted a current folder no run accepts (`~`, `/`) as sandbox-writable, so `login` (and `doctor`'s OpenCode check) started in `~` refused `~/.local/bin/claude`; now left out (test). Checked and kept: `Start` reads every route's credential (`proxy.New`), so a bad Claude credential stops the run and the banner reuses the cached login (test added). Docs: token file name, ADR 0005 order. Verified after: `make check`, behaviour diff (8 cases, all intended), smoke + `doctor --test` 46/46 macOS, 0 failed in Debian container and Ubuntu 24.04/26.04 VMs.

## 2026-11-21 — Claude login expiry: setup-token, expiry notes, clear mid-run error (F47)
- Claude preset credential in Claude Code's order: `ANTHROPIC_API_KEY` > `CLAUDE_CODE_OAUTH_TOKEN` (`claude setup-token`, new route source `claude-setup-token`, read on the host only) > host login (`policy.ClaudeCredential`, also used by `doctor`). Placeholder stays in `ANTHROPIC_AUTH_TOKEN`. Claude preset only.
- Run banner and `doctor`: login valid until (access token: 8 h, measured), warning when expired or the sign-in (`refreshTokenExpiresAt`, undocumented, skipped when absent) ends within 3 days, `claude setup-token` named; note when host `ANTHROPIC_BASE_URL`/`ANTHROPIC_AUTH_TOKEN` are set (not used). Dry run reads no login.
- Mid-run: a host credential that cannot be read on a model route → 403 `authentication_error` JSON with the fix (was plain 502). Stub test with Claude Code 2.1.311: 401 and 502 retried > 150 s, 403 fails at once and prints the message.
- Verified: unit tests (order, route, no token/variable inside, 403 shape, notes); `make check`; `doctor --test` 45/45; real `run claude -p` with the login (banner shows expiry, replies); fake setup-token reaches Anthropic as OAuth Bearer (401 "OAuth access token is invalid"); `--secret anthropic` ignores it; mid-run expiry end to end: real `run claude -p` with the real login whose `expiresAt` a test wrapper around `security` moved 25 s ahead: 3 requests passed, then one DENY and Claude printed the 403 message at once (no retries), exit 1; `doctor --test` 45/45 on the final build. Setup-token route end to end: real `run claude -p` with `CLAUDE_CODE_OAUTH_TOKEN` set to a valid OAuth access token (the login's, same token type and header as a setup-token; never printed): banner names it, Claude replies. Not tried: a token minted by `claude setup-token` itself (only its 1-year lifetime differs).
- Review (subagent): no critical/major. Fixed: banner reuses the login the proxy read (no second Keychain prompt), the 403 carries `X-Proxy-Error: host-credential-unavailable` (not a policy block), "sign-in ended" wording.

## 2026-11-21 — Open questions closed: key route, Claude token refresh
- srt mask mode vs our `parentProxy` route: parentProxy confirmed (ADR 0010 consequence): strict mode and the F46 git limits need plaintext route requests; mask mode leaks via bodies (#714) and needs a CA in every runtime.
- Claude OAuth refresh by sandboxai: no (rotating refresh token, undocumented flow, host `claude` run would execute sandbox-writable hooks). Planned instead: `CLAUDE_CODE_OAUTH_TOKEN` from the host env and an expiry warning (gaps F47).

## 2026-11-20 — git identity inside without ~/.gitconfig (F45)
- git inside had no name/email (home hidden) and warned about `~/.config/git/ignore` on every add/status. `~/.gitconfig` stays hidden (it can hold tokens); the host reads `user.name`/`user.email` with `git -C <workdir> config --global --includes` (includeIf per folder) and the global ignore file, srt writes both into the run's temp dir, `GIT_CONFIG_GLOBAL` points there. Not env `GIT_AUTHOR_*`: those would beat a repo's own `user.email`. Skipped with an own `GIT_CONFIG_GLOBAL` or a grant on the global config; macOS without developer tools: skipped (the `/usr/bin/git` stub opens a dialog).
- Verified: unit tests (identity only, no credential/token/insteadOf/extraHeader; includeIf; ignore file; skips); real run: commit inside as the host identity, no warning, `~/.gitconfig` still EPERM; smoke has 3 git checks (the warning check fails on the old code).

## 2026-11-20 — LOGNAME passed into the sandbox
- `LOGNAME` passed like `USER` (was stripped; Claude Code then showed `LOGNAME=root`). Verified: inside `LOGNAME=andiprivat`; behaviour diff changes only the env line and help. Recorded: G24 (srt's proxy username holds the command), F45 (git identity without `~/.gitconfig`).

## 2026-11-20 — Account home hidden even with another HOME
- With `HOME=<scratch>` (the documented way to test `allow`) the real home was readable inside: `ls ~/.ssh` listed keys, the G1 canary was readable. Every deny was built from `$HOME` (`os.UserHomeDir`). Now `policy.Default` also hides the account's home from the OS user database (`os/user`; without cgo only `/etc/passwd` on Linux, LDAP accounts not covered, G23) and adds its credential denies when it differs from `$HOME`; workdir and grants may not contain it either. `$HOME` still decides config and agent state, so scratch-HOME tests keep working. Skipped: account home `/` or missing. Trade-off: with a scratch HOME, tools installed under the real home (`~/.local/bin`, nvm) are hidden too (EPERM); a preset's own binary there is still opened (`openAgentBinary` checks both homes), but presets need the real HOME anyway (login, config). `doctor` says so: `info home` when HOME is not the account home, `warn home` naming the first PATH entry under the account home (not a FAIL).
- Not an escape before: only whoever starts sandboxai sets its HOME, and a nested run stays inside the outer sandbox. Defense in depth for launchers with a wrong HOME and for tests that looked safer than real runs.
- Verified: the 2 new escape tests (scratch HOME: real home dotfile, real `~/.ssh`) failed before the fix, `doctor --test` 45/45 after (macOS); unit tests; `make check`; `doctor` with a scratch HOME prints both lines (PATH hit `~/.rd/bin`), with the real HOME neither.
- Review fixes: HOME and account home compared as the same folder on disk (`os.SameFile`: symlinks, macOS/Windows case); the escape tests' scratch HOME sits inside the real home (Linux CI covers nested hidden homes); the escape probes run with the scratch HOME too, and are skipped (not failed) when `doctor --test` itself runs under another HOME; HOME restored even when it was unset; one containment check (`policy.Within`); doctor says "HOME is unset" instead of `HOME=`.
- Linux verified locally from the Mac: Debian container and Lima VMs on Ubuntu 24.04 and 26.04 (new `linux/ubuntu.sh`, real AppArmor restriction): `doctor` names srt's fix on fresh VMs (26.04 also the bwrap profile), after it smoke 0 failed and `doctor --test` 37/37 on all three. Smoke fixes: canary instead of `ls` (missing folder looked hidden), `~` check counted (was in a subshell), blocked host checked by the proxy's 403 (curl on 26.04 exits 7, not 56).

## 2026-11-18 — Claude: settings changes inside
- `/model` inside saved nothing (settings.json read-only by design) and Claude's EPERM message names no fix. The claude preset adds a settings sentence to its system prompt: which settings files are read-only (user and project `settings*.json`, `CLAUDE.md`, hooks, skills, commands, agents, plugins, keybindings), so `/model`, `/permissions` and memory edits last one session; lasting changes on the host, one run: `run claude --model NAME`. Claude only (`appendClaudePrompt`); the shared note stays agent neutral.
- Review fixes: `/config` dropped from the note (some options go to the sandbox's own `.claude.json`, writable and kept); all deny-write files named; not added to `-p`/`--print` runs (no slash commands); test checks the note is there. Recorded: F43 (host `CLAUDE_CONFIG_DIR`), F44 (OpenCode has no such hint).
- Verified: tests; real `run claude -p` with the first wording, asked about the EPERM, answered with the host fix and the one-run flag; dry runs: interactive gets the sentence, `-p` does not.

## 2026-11-18 — doctor inside the sandbox
- Inside, doctor ended "not ready": `FAIL allow` (config hidden, EPERM), plus `tui` and OpenCode-version warnings from hidden host files. Now it detects srt (`SANDBOX_RUNTIME`, set by srt) and says it checks the host, points to `sandboxai help`, exit 0. Not a security check (the variable can be set by anyone).
- Verified: `run -- sandboxai doctor --test` inside prints the notice, exit 0; host doctor unchanged.

## 2026-11-18 — `run --dry-run --srt`
- Export of the srt settings: `--srt` with `--dry-run` prints only the settings JSON (info lines on stderr suppressed; warnings and errors still shown), for exactly that run's flags and command. Per-run values stay placeholders (`<per-run token>`, `<per-run runtime dir>`, port of the dry run's proxy). `--srt` alone refused. Placeholders no longer escaped as `\u003c` (also in plain `--dry-run`).
- Verified: test (valid JSON, placeholders, real token absent); output parses as JSON; `--allow-net` reaches it.

## 2026-11-18 — doctor: model unknown to Claude
- User report: `run` showed `Model "claude-fable-5-2" isn't recognized`, the host did not. Inside, Claude talks to our proxy (`ANTHROPIC_BASE_URL`, banner "API Usage Billing") and knows only the models built into its version; Fable 5.2 needs >= 2.1.321, Homebrew's `claude-code` cask was at 2.1.311 (`claude-code@latest`: 2.1.327).
- `doctor` warns when the `model` in user/project Claude settings is a full ID missing from the installed Claude bundle (aliases skipped; no warning if the file lists no model IDs, e.g. a wrapper).
- Verified: tests (chunk boundary, ID normalization); scratch HOME: `claude-fable-5-1`, `claude-opus-5-5[1m]`, `fable` quiet, `claude-fable-5-2` warns (`claude-fable-5-2 needs a newer Claude Code` + update command for the install: Homebrew cask -> `claude-code@latest`, npm, else `claude update`); doctor ~0.9 s.

## 2026-11-18 — Review round 7
- Copilot logout step asks the store afterwards (`auth list --format json`, credential id): marker removed once the placeholder is gone, also when it was gone before (a failing logout no longer repeats on every start).
- Agent links only recorded by the preset (`Policy.AgentLinks`); `run` creates them after the backend accepted the host, never in a dry run. Backend selection moved before the agent preset.
- Checked, no change: pruning removes only links whose target is gone (they cannot start anything; inside only the old version is readable anyway); host `auth list` per start (decided earlier).
- Verified: tests, escape 37/37, dry run creates no link, Claude and Copilot reply.
- Fix: OpenCode's host checks looked up the not-yet-created link (argv[0] already rewritten), so every dry run and the first run after an OpenCode update skipped stored keys and Copilot silently (`--secret anthropic` stopped with "not set"). Presets now resolve the real binary via `Policy.hostBinary` (recorded link -> target). Regression test goes through `ApplyAgent` with no link.
- Regression fix: removing OpenCode's `binDir` grant broke npm installs under home on a system node (`~/.npm-global`): the script was unreadable. `openAgentBinary` now opens a script's package folder (`node_modules/<pkg>`, or only the file outside a package, never a bin folder), starts it by its real path (the npm bin folder is hidden), and warns only when the shebang's interpreter is in home (nvm, F38). Not through an agent link: bwrap binds the link as a plain file, so the script's own path (Node `__dirname`) points away from its package. Verified: unit tests; real run of an npm-style script under home starts and reads its package file.
- Scripts open the whole (outermost) `node_modules` folder, not the package: bun keeps the platform package (`opencode-linux-x64`) next to it. pnpm's `/bin/sh` shim stays a gap (F38). One `readShebang` for script detection and interpreter.
- Own `github-copilot` route (`--policy`): placeholder imported only when its header is `Authorization` (else the placeholder would go upstream, or the route is not meant for OpenCode); such a route also never triggers the placeholder logout.

## 2026-11-18 — Review round 8
- Link pruning also removes `.tmp-<pid>` links of killed runs, once older than a minute (a younger one may belong to a run creating its link now). `TestStartWithoutCopilot` no longer defers the first session's cleanup (ran twice, second session never closed).
- Own `github-copilot` route with a non-`Authorization` header: a placeholder from an earlier run stays and goes upstream (not a secret); accepted, ADR 0016. ADR 0016 Copilot entry brought in line with the code (import every start, `--standalone` first, marker rule).
- Recorded, not fixed: F40 (Copilot without opt-in: host `auth list` and import every start, dry-run side effects), F41 (writable check before `Setup`), F42 (whole npm global `node_modules` readable), F37 extended (`openCodeUpstream` global cache).
- Verified (Linux/WSL2): `make check`, escape 37/37, `run claude --version`, `run opencode --version`. macOS not run.

## 2026-11-18 — Review round 6
- Logout of the Copilot placeholder only when the host answered without a Copilot login (the store is shared by parallel runs; a route that fails once leaves it, the start warning explains). Wrapper mode decided at setup: import when the route is up, or logout.
- Own `github-copilot` route (`--policy`): placeholder imported too, pointing OpenCode at it.
- Dry run notes optional routes (credential and API checked at start).
- Checked, no change: agent binary planted in a preset-writable folder (`~/.claude`) only ever runs inside the sandbox, as it did before via PATH (no host use; host checks see the real path); host `auth list` per start ~0.7 s (needed to know about Copilot).

## 2026-11-18 — Review round 5
- Copilot placeholder imported on every start with the route up (OpenCode skips it when present, ~0.4 s): a placeholder lost inside comes back (was: marker blocked re-import). (Logout rule changed again in round 6.)
- Agent links: one folder per target (`bin/<hash>/NAME`), never repointed, so parallel runs and agent updates cannot switch a running session's binary; links to removed versions pruned.
- Verified: tests, escape 37/37, Claude and Copilot (fresh link and repeat). One Copilot run gave no answer once, not reproduced (OpenCode's Copilot model list has a 5 s timeout; suspected).

## 2026-11-18 — Review round 4 (agent binary, Copilot)
- Agent binary in home: started through a link with the agent's name (`~/.local/state/sandboxai/bin/NAME`, read-only), so the process keeps its name (herdr, multi-call binaries, shell name checks); left alone when found in a sandbox-writable folder, so the preset's host checks see the planted link (was weakened by resolving first).
- Routes get `Optional`/`ReadyEnv` (presets only): an optional route whose credential fails at start is dropped with a warning; the wrapper imports the Copilot placeholder only when sandboxai sets `SANDBOXAI_COPILOT=1` (route up), else logs it out. Logout only when the host answered and has no login (not for an own route or no answer). `--standalone` first; failures print a warning.
- Enterprise URL with port/path/user: refused, not guessed. `doctor` TUI check: project settings and `managed-settings.d`.
- Verified: tests, escape 37/37, Copilot fresh import + repeat, Claude via the link.

## 2026-11-18 — Copilot review round 3
- Copilot route optional: checked at start (`session.copilotRoute`); a missing/bad host login warns and drops only Copilot (was: aborted every opencode run). Upstream = the host login's API (`apiEndpoint`, `copilot-api.<enterprise>`, default), https only; Business/Enterprise no longer refused.
- Inside step: import once (marker), marker kept until a logout succeeds. `doctor` TUI check: no user-level `settings.local.json`.
- Checked, no change: srt's seccomp folder holds only `apply-seccomp`; script installs under home (bun/npm) did not work before either (F38); `auth list` per start ~0.7 s; Claude by its versioned path (works, install detection not seen to complain).
- Verified: tests, escape 37/37, real Copilot reply inside, host store unchanged.

## 2026-11-17 — GitHub Copilot in the opencode preset (F31)
- Research (binary + stub server, no real token): Copilot plugin needs an OAuth login in OpenCode's store; `gho_` token sent directly (no exchange) to `metadata.apiEndpoint` / `api.githubcopilot.com`.
- Built: placeholder login imported into the sandbox's own store **inside the sandbox** (shell step before `opencode`; review found the first version ran the host binary on sandbox-writable dirs = escape), logout when the host login is gone (marker), route `github-copilot`, token read on the host from `auth export` (active login; other endpoints refused). `doctor` auth line mentions Copilot.
- Review fixes: metadata test accepts curl 5/7/52/56 or any `HTTP/x 403` with `x-proxy-error: blocked-by-*`; Copilot endpoint compared case/slash-insensitively; `doctor` TUI check reads managed settings; script warning only outside granted folders. Checked, no change: `expires: 0` (same as the real login; a refresh would go to blocked github.com), `auth list` ~0.7 s per start.
- Verified on WSL2: Copilot models listed inside, Claude Haiku replies (also `--strict`), escape tests 37/37, host store unchanged, no token inside. GPT models unavailable for this account on the host too (stub-tested only).

## 2026-11-17 — WSL2 on a real host (P2)
- Host: WSL2, Ubuntu 22.04, kernel 5.15, Node via nvm, Claude native install in `~/.local`, run inside herdr.
- Found: srt's seccomp helper lives in `~/.nvm/...`; the hidden home made it unreadable inside, so every command exited 127, and 28 "blocked" escape tests passed anyway (any non-zero exit counted). Fix: helper added to srt's `allowRead`; escape tests now stop unless `true` runs first.
- Found: native `claude` (`~/.local/bin` -> `~/.local/share/claude/versions/X`) not found inside. Fix (`ApplyAgent` -> `openAgentBinary`, every preset): an agent binary in home is opened read-only as a single file, never its folder, and started by its real path; scripts there (npm/nvm) are left alone with a warning (F38). Replaces opencode's folder grant (`binDir`), which opened e.g. all of `~/.local/bin`.
- Metadata test: passes only on curl exit 7 or a 403 with `X-Proxy-Error: blocked-by-*` (srt answers `blocked-by-allowlist`); a timeout fails. `doctor` TUI warning only when claude is installed; `"tui": null` is no choice.
- Interactive `run claude`: fullscreen prompt inside, "Yes" breaks the session (F14); `doctor` warns when no host renderer is chosen and names the fix.
- Verified: `doctor --test` 37/37, `run claude -p` replies, `run opencode --version`. Local `make check` lint fails: installed staticcheck older than Go (tooling, not code); vet and `go test -race` pass.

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
