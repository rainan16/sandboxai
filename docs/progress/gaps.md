# Known gaps

Last updated: 2026-11-21 (macOS and Linux on srt 0.0.83). The only gap list: open items only, one row each (problem, plan, source). History lives in git, reasons in the ADRs; closed items keep a one-line entry at the end so IDs in code and docs still resolve. IDs are never reused. Background on W* items: `../research/srt-wrapper-gap-analysis.md`.

Severity: High = agent can reach secrets or escape policy today; Med = weaker than intended or missing platform; Low = UX/robustness.
Source: where the idea or fix comes from (omac = TNG oh-my-agentic-coder, Apache-2.0, code reusable with attribution; see `../research/landscape-2026-11.md`).

## Security
| ID | Sev | Gap | Plan | Source |
|---|---|---|---|---|
| G1 | Low | Home is hidden (closed part, see below), but system dirs outside it (`/etc`, `/Users/Shared`, `/opt`) stay readable | Narrow reads outside home (ADR 0008) | self-test 2026-11-14 |
| G2 | Med | Writable project lets the agent plant code that runs later on the host. `.git/hooks`, `.git/config` (srt's mandatory denies) and project `.claude/settings*.json`, `hooks`, `skills` (default `deny_write`) are blocked, escape tests on macOS, Linux and WSL2. Open: build scripts (Makefile, package.json scripts) and git hook targets (scripts a protected hook calls, husky's `core.hooksPath` folder) stay writable by design; symlinked agent config is not protected (G27) | Warn on changed build scripts |  |
| G3 | Med | Agent config dirs with logins: done for claude and opencode (own state, keys injected); open for codex (W5) | Codex preset with token routes |  |
| G5 | Med | Proxy refuses private, CGNAT, ULA, multicast and IPv4-mapped addresses. Open: NAT64 (64:ff9b::/96) not decoded; CONNECT allows any port on an allowed host | NAT64 decoding; port hard-deny | omac |
| G6 | Med | Any allowed host is an exfiltration channel (no TLS inspection by design, ADR 0007) | Interactive approval (W9), audit log (W10), minimal default allow list | omac |
| G7 | Med | Routes let the agent spend the user's API key or subscription freely | Per-route method/path allow list, budget limits |  |
| G8 | Med | `.env` hiding uses globs; under srt on Linux globs only match files that exist at start | Mid-session watch or deny by directory | omac |
| G9 | Med | srt `allowPty: true` (needed for the TUI) lets the agent open ptys and write to the user's other terminals (output only; TIOCSTI refused) | Ask upstream for a narrower pty rule |  |
| G10 | Med | Settings trust (W6): an explicit `--policy` file can add folders, hosts and routes (it cannot drop denies; same checks as flags). Repo config is never auto-loaded (0009) | Security settings only from user-global config; repo config may only narrow | omac |
| G11 | Med | Dependency on srt, a beta research preview | Pin version, re-run `doctor --test` on every bump (ADR 0010) |  |
| G12 | Low | Agent can see the sandboxai binary and args; HOME reveals the username | Acceptable; document |  |
| G13 | Low | `~/.claude/settings.json` (+`.local`) is readable inside (Claude needs it; deny-write only): a secret there (`env`, `apiKeyHelper`) reaches the agent, `permissions.allow` leaks other project paths. Accepted as config, not a secret store (ADR 0005); `doctor` warns on `env`/`apiKeyHelper` | If needed: scrubbed copy via `CLAUDE_CONFIG_DIR`, real one hidden | self-test 2026-11-14 |
| G14 | Low | `~/.claude/shell-snapshots/` is writable inside, and the host Claude Bash tool sources snapshots from there (fresh random name per session, so a planted file is not auto-sourced). Can't be deny-write: the sandboxed Bash tool writes there too | Redirect the sandboxed agent's snapshots to a private per-run dir | self-test 2026-11-14 |
| G16 | Low | Remote MCP servers with `headers` work via a proxy route. Open: stdio servers with `env` stay host-only; secret detection by field only (a token in `args` or `url` is copied); `headersHelper` runs inside without host secrets; not tried against a real authenticated server | Flag token-like `args`/URL params; route a stdio server's API host if known | G15 follow-up 2026-11-14 |
| G17 | Med | Provider-side web tools (Anthropic `web_search_*`, `web_fetch_*`, MCP connector; OpenAI `web_search*`) bypass the allow list (prompt injection). Strict mode (ADR 0012, off by default) refuses them; matched by prefix, so a new tool name passes; other providers not reviewed | Re-check tool lists on each Claude version bump; add Codex providers with its preset | user report 2026-11-14 |
| G18 | Medium | Local ports (ADR 0013) are all-or-nothing in srt: the agent reaches every host localhost service, a `0.0.0.0` listener may be reachable from the LAN. Off by default and in strict mode. OpenCode on macOS needs them for its own server (F54) | Ask upstream for loopback-only bind and sandbox-owned ports | F27 review 2026-11-15 |
| G20 | Low | Local-port escape tests only probe IPv4 loopback; a `0.0.0.0` bind and a `::1` connect are never tested | Add both probes to the default, allowed and strict sets | code review 2026-11-15 |
| G21 | Low | `opencode --server URL` attaches to a server outside the sandbox (tools run on the host). Needs local ports and the hidden server password; the preset adds `--standalone` | Refuse `--server` in the opencode preset, or warn | opencode preset 2026-11-15 |
| G22 | Med | opencode preset: host OpenCode config dir is readable inside, so a literal `apiKey`, MCP `headers`/`environment` or a plugin's account file reaches the agent. `doctor` warns; docs/guide/usage.md says use `opencode auth login` or env | Grant only the parts OpenCode needs, or inline the config without secret fields | review 2026-11-15 |
| G23 | Low | Hiding the account home under another `HOME` relies on `os/user`; cgo-free Linux builds read only `/etc/passwd`, so an LDAP/sssd account silently falls back to `$HOME` | `getent passwd UID` fallback, or `doctor` warns when the lookup fails | code review 2026-11-20 |
| G24 | Low | srt's proxy variables inside carry the username `srt.<base64 of the command>` and srt's per-run proxy password in plain text; tools that log proxy URLs record both. Harmless by design (keys never on the command line; password allows only what the sandbox may), but a secret typed into `-- CMD` args would be logged | Ask srt to drop the command from the username; document "no secrets in `-- CMD` args" | agent inside sandboxai, 2026-11-20 |
| G27 | Med | Agent config reached through a symlink (`.claude/skills -> ../skills`, a linked `.claude`, `~/.claude/skills`): deny-write (G2) does not hold (macOS: writes via link and target succeed), so the host agent loads planted skills/hooks. Warned by design (`Policy.LinkedConfig`, run + `doctor`). Open: nested `**/.opencode` links (macOS) unchecked; Linux not tried | Optional deny-write of link targets if asked | agent inside sandboxai, 2026-11-22 |

## Platform
| ID | Sev | Gap | Plan | Source |
|---|---|---|---|---|
| P1 | Med | Windows native not implemented (wintoken stub) | srt Windows alpha; known holes WX2 (SMB, wsl.exe not filtered), WX3 (Schannel tools fail TLS) | srt |
| P2 | Med | WSL2 verified on a real host (Ubuntu 22.04, 37/37, `run claude -p`; drives, `/mnt`, `/run/WSL` hidden; WX1 covered by an escape test). Open: interactive TUI in herdr/Windows Terminal; Ubuntu 24.04 WSL2 (P9) | Run `doctor --test` on Ubuntu 24.04+ WSL2 with srt's sysctl |  |
| P3 | Med | microVM backend not implemented | After Windows |  |
| P4 | Low | Install needs Node + npm + ripgrep (W8); release binaries are not signed or notarized | `sandboxai setup`, later bundle srt (ADR 0010); signing or a Homebrew tap |  |
| P5 | Low | README pins the release version (badge, file names), bumped by `make release`, because the repo is private and all 0.x releases are GitHub pre-releases | On going public (CI fails until done): version-free asset names, shields.io badge with `include_prereleases`, link the Releases page; drop the README bump, its `release.yml` check and the CI guard; add `gh attestation verify` to the README (private repos on the Free plan get no attestations). Going public also makes macOS CI free | Best-practice check 2026-11-15 |
| P6 | Low | Linux refuses local ports (srt ignores `allowLocalBinding`; the command has its own loopback). Listening inside works; host localhost unreachable | Port forwarding host → sandbox netns (socat pair per port), then allow it on Linux; see G18 | code review 2026-11-15 |
| P7 | Low | srt on Linux differs from macOS: (a) seccomp blocks all Unix sockets, so Claude sessions in one run can't message each other; (b) `denyWrite` takes no patterns, so `**/.env` stops reads, not writes; (c) `denyRead` globs expand at start; (d) hidden home is a throwaway tmpfs (writes succeed, vanish on exit) | (a) known limit; (b)(c) ask upstream or list paths literally; (d) noted in docs/guide/known-limits.md | srt README, Docker test 2026-11-15 |
| P8 | Low | The run banner says "local ports allowed" before the Linux backend refuses the run | Check backend support before the banners (`Supports(Policy)`) | Docker test 2026-11-15 |
| P9 | Med | Ubuntu 24.04+ needs srt's machine-wide userns sysctl (25.04+: also Ubuntu's `bwrap-userns-restrict` off); no AppArmor policy works (ADR 0015). `doctor` names the fix; CI runs it | Upstream (not filed, user 2026-11-15): srt helper without a nested userns, README note for 25.04+; revisit a narrower fix if srt changes | user, `/code-review` 2026-11-15 |

## Features / UX
| ID | Sev | Gap | Plan | Source |
|---|---|---|---|---|
| F1 | Med | Secrets from host env or Claude Keychain item only; no generic OS keychain. The saved Claude token (F48) is a plain 0600 file, readable by any host program as the user, valid a year | Keychain / Credential Manager / Secret Service. macOS caveat (stdlib only, `security` CLI): items trust `/usr/bin/security`; only `-T ""` asks, then on every run | side-agent review 2026-11-21 |
| F2 | Med | Presets: claude and opencode; codex open (W5) | Codex, with `Agent.Instruct` for the sandbox note | omac, nono |
| F3 | Low | No interactive approve/deny (W9), no full audit log or `why` (W10). srt refuses unknown hosts before our proxy sees them and reports them only under `SRT_DEBUG` (srt 0.0.83); a log of our proxy's own denials was built and dropped (nearly empty) | srt upstream: report denials on a file/fd; or our proxy as the only gate (`httpProxyPort`/`socksProxyPort`; srt then sends no token, so G19 returns with local ports; needs an ADR), then live approval via `--control-fd` | omac, nono (`why`), srt |
| F4 | Low | Host upstream proxy (corporate HTTP(S)_PROXY) ignored | Honour it when dialing out |  |
| F5 | Low | No tool-cache scopes; tools writing to ~/.cache may fail | Cache scopes | omac |
| F6 | Low | CI has no Windows/WSL2 runs (Linux check + escape tests on every push, macOS on demand) | Windows/WSL2 jobs with those backends |  |
| F7 | Low | Docker and Gradle daemon not supported inside; localhost dev servers need local ports (F27). Docker stays host-only (host socket = escape); Gradle workaround in docs/guide/known-limits.md untested | Test Gradle (`--no-daemon` + project `GRADLE_USER_HOME` vs. local ports + `~/.gradle`) |  |
| F8 | Low | `~/.npmrc` is denied outright; npm installs needing a registry token fail | Offer a token-stripped copy | omac |
| F9 | Low | Policy is fixed for the whole run; `sandboxai allow net` takes effect on the next start | Static (filesystem) vs hot-reloadable (network) sections; srt `--control-fd` | OpenShell |
| F10 | Low | Agent state files copied in/out are not symlink-safe | Symlink-safe copy-in/copy-out of harness state | omac |
| F11 | Low | No workspace snapshot or rollback | Snapshot before run, `sandboxai rollback` | nono |
| F12 | Low | Skills/tools that need secrets run inside the sandbox | Host-side sidecars via socket, human approval pinned to bundle hash | omac |
| F14 | Low | herdr: sandboxed Claude panes get no `agent_session` (herdr socket blocked), so no resume after a herdr restart; last frame stays on screen after exit (cause unverified). WSL2: the fullscreen-renderer prompt can't be accepted inside (`doctor` warns) | The claude preset now sets `--session-id` (F53); with `HERDR_ENV=1` add host `herdr pane report-agent-session`. Allowing the herdr socket would let the agent drive herdr | user report 2026-11-14 |
| F16 | Low | macOS 27 `mktemp` (no `-p`) ignores `TMPDIR` and uses the shared per-user temp dir, not writable inside; `mktemp -p "$TMPDIR"` works | Known limit; the shared temp dir stays closed | self-test 2026-11-14 |
| F19 | Low | Skills symlinked out of `~/.claude/skills` (e.g. into `~/.agents/skills`) can't be read inside (target under hidden home) | Resolve symlinks in `~/.claude/{skills,agents,commands}` and grant targets read-only | debug log 2026-11-14 |
| F20 | Low | Plugin `.in_use` markers can't be written (plugins deny-write); a host update could remove a plugin from under a running sandboxed session | Accept; if it bites, allow write to `plugins/cache/*/.in_use` only | debug log 2026-11-14 |
| F21 | Low | `ps`/`pgrep` fail inside (setuid binary; srt allows process info only for the same sandbox). No visible break in Claude | Known limit, keep blocked (process list leaks host info) | debug log 2026-11-14 |
| F22 | Low | Local plugin marketplaces in other project dirs can't be read (hidden) → warning on start | Expected; `--allow-read` when needed | debug log 2026-11-14 |
| F23 | Low | Blocked hosts look like generic errors (`fetch failed`, `ENOTFOUND`); the 403 reason is lost without TLS interception (ADR 0007). Presets get `policy.SandboxNote` (ADR 0011: claude, opencode); shells and `-- CMD` get nothing | Codex `Instruct` with its preset (F2). Rejected: `AGENTS.md`/`CLAUDE.md` in the project, Claude's undocumented env vars | user request 2026-11-14 |
| F24 | Low | Claude's `Instruct` skips subcommands via a hardcoded list (`claudeSubcommands`); a new subcommand may reject `--append-system-prompt` | Re-check `claude --help` when bumping `ClaudeTestedVersion` | 2026-11-14 |
| F26 | Low | macOS `curl` falls back to Keychain trust when `/etc/ssl/cert.pem` lacks a root; blocked inside, so such hosts fail TLS (exit 60). Seen on a GitHub macOS runner; likely hits Keychain-only corporate CAs. Cause unverified | Workaround: CA as PEM via `--env SSL_CERT_FILE` + `--allow-read`; check whether srt can allow the trust service | CI 2026-11-14 |
| F28 | Low | Cleanup: `policy.SandboxNote` builds the ports text from two near-identical strings; the copies already differ | One `switch` with a shared prefix | code review 2026-11-15 |
| F29 | Low | Cleanup: boolean allowances (`web-search`, `local-ports`) are spread over `cmdAllow`, `Config.Len`, `Config.Apply`, list output and usage | Table `{name, *bool, note}` on `Config` | code review 2026-11-15 |
| F30 | Low | srt exits 0 when a signal killed the command; a terminal Ctrl-C reaches the command directly, so the run exits 0 | Report upstream (128+N); documented in docs/guide/known-limits.md and `help` | `/code-review` 2026-11-15 |
| F31 | Med | opencode preset routes only anthropic, openai and GitHub Copilot (ADR 0016). Other providers (OpenRouter, xAI, custom) and local model servers on host localhost fail inside. Copilot: Business/Enterprise untried with a real login, GPT models only stub-tested, depends on OpenCode internals (`apiEndpoint`, import format) | Generic route per `providers.NAME.settings.baseURL` + key from `opencode auth export`; narrow loopback route for local model servers | opencode preset 2026-11-15 |
| F32 | Low | OpenCode sessions inside and on the host are separate (host database holds all credentials) | `opencode session export/import` on the host if wanted | opencode preset 2026-11-15 |
| F33 | Low | OpenAI Responses over WebSocket refused on route hosts (strict mode can't check frames); clients fall back to HTTP | Keep refused unless a client stops falling back | opencode preset 2026-11-15 |
| F34 | Low | opencode preset not yet run interactively (TUI) or with a model call that succeeds | Real TUI session with a working key | opencode preset 2026-11-15 |
| F35 | Low | opencode preset sets `XDG_*_HOME` for the whole run (OpenCode has no own variable; `OPENCODE_TEST_HOME` moves nothing, `OPENCODE_DB` only the database), so tools the agent starts put data in the OpenCode state dir | Upstream variable; or reset XDG for the agent's shell | review 2026-11-15 |
| F36 | Low | Nested project OpenCode config (`**/.opencode`, `**/opencode.json[c]`) is deny-write on macOS only (srt Linux: no globs); nested `.claude/settings.json` unprotected on both | Ask srt for write-deny globs on Linux; add nested `.claude` globs | review 2026-11-15 |
| F37 | Low | Agent-specific credential plumbing in shared code: each `Route.Source` adds a branch in `session.HostSecret`/`HostHeaders`; `Route.Helper` field; `openCodeUpstream` reads a package-global cache filled by an earlier `headers()` call | Per-source credential hook (headers + upstream, own state) when the third store arrives | `/code-review` 2026-11-15 |
| F38 | Low | npm `claude` under nvm can't start (`node` under hidden home); pnpm shims open only the shim. Same for npm-global tools under home in `-- CMD` runs | Open the Node install folder read-only when the interpreter is under home; pnpm: follow the shim's target | WSL2 test 2026-11-17 |
| F39 | Low | An agent binary under a path the preset denies (e.g. OpenCode under `~/.local/share/opencode`) → EPERM at start | Warn at start when the resolved binary is under a deny path | review 2026-11-17 |
| F40 | Low | OpenCode Copilot is on whenever the host has a Copilot login: every start runs host `opencode auth list`/`export` (~1 s, also `--version`); `--dry-run` runs the host binary and writes a file | Opt-in (`--secret github-copilot` / `sandboxai allow`); skip host calls and writes in dry runs | `/code-review` 2026-11-18 |
| F41 | Low | `openAgentBinary` runs before the preset's `Setup`, so its writable check misses folders the preset opens later (`~/.claude/local/claude` starts though sandbox-writable) | Preset declares writable folders before `Setup`, or check after it | `/code-review` 2026-11-18 |
| F42 | Low | A script agent opens its outermost `node_modules` read-only: under npm every global package is readable inside | Open only the agent's package plus `<name>-<os>-<arch>` siblings | `/code-review` 2026-11-18 |
| F43 | Low | Host `CLAUDE_CONFIG_DIR` is ignored: the sandbox reads `~/.claude/settings.json` while host changes go elsewhere | Use the host's `CLAUDE_CONFIG_DIR` when set, or `doctor` warns | `/code-review` 2026-11-18 |
| F44 | Low | Only Claude is told its settings are read-only; OpenCode config changes end in a bare EPERM | Per-preset settings sentence via the agent hook | `/code-review` 2026-11-18 |
| F49 | Low | Host `ANTHROPIC_BASE_URL`/`ANTHROPIC_AUTH_TOKEN` (gateway users) are ignored by the claude preset: the run goes to api.anthropic.com; banner and `doctor` only print a note | Route to the host's base URL with its token, if asked | F47 review 2026-11-21 |

## Closed
One line each; details in git history (date) and the ADRs.

- G1 (home part) — 2026-11-14: home hidden, only workdir + grants readable; 2026-11-20 account home too. Open rest: row G1.
- G15 — 2026-11-14: own Claude config via `CLAUDE_CONFIG_DIR=~/.claude`; host `~/.claude.json` hidden.
- G19 — 2026-11-15: per-run proxy token (`Proxy-Authorization`), only in srt's settings file.
- G25 — 2026-11-21: symlinked workdir/grants checked resolved.
- G26 — 2026-11-21: wildcards refused in workdir and grants. Later option: pass grants to srt as literal entries.
- F13 — 2026-11-14: superseded by G15 (own config in writable `~/.claude`). Open rest: check other presets for atomic saves via a temp file next to a write-only target.
- F15 — 2026-11-14: per-run `CLAUDE_CODE_TMPDIR`; Bash tool works inside.
- F17 — 2026-11-14: per-run `XDG_RUNTIME_DIR`; sessions in one run can message each other (macOS).
- F18 — 2026-11-14: superseded by G15 (lock in writable `~/.claude`).
- F25 — 2026-11-14: won't fix: Claude permissions stay separate from sandbox grants.
- F27 — 2026-11-15: opt-in local ports (ADR 0013). Remaining risk: G18.
- F45 — 2026-11-20: git `user.name`/`user.email` and global ignore via `GIT_CONFIG_GLOBAL` (not `GIT_AUTHOR_*`: would beat a repo's own `user.email`). More keys (aliases) only from an allow list, if asked.
- F47 — 2026-11-21: `CLAUDE_CODE_OAUTH_TOKEN` route, expiry notes, 403 on mid-run expiry; sandboxai never refreshes the login.
- F48 — 2026-11-21: `sandboxai login claude` / `logout claude`. Open: PATH entries into earlier workdirs could find a planted `claude`; revoking on claude.ai not checked.
- F46 — 2026-11-21: git route per host, `allow git HOST/OWNER/REPO`, host `git credential fill`, only smart-HTTP endpoints, ref deletion and non-fast-forward pushes refused (ADR 0018). Open: credential per repo path (`credential.useHttpPath`), Git LFS.
- F50 — 2026-11-21: yellow warning with the fix (`cd` to the repo root) when a run starts below a hidden git repo root (Claude 2.1.323+ shows a Settings Error for the repo-root `.claude/settings.local.json` it cannot vet). The workdir stays the start folder on purpose; no auto-widening to the repo root.
- F51 — 2026-11-22: won't fix: no branch prefix limit; docs/guide/usage.md says to keep CI secrets in protected environments/variables before `allow git` (ADR 0018).
- F52 — 2026-11-22: Claude placeholder moved to `CLAUDE_CODE_OAUTH_TOKEN` (ADR 0005): subscription instead of "API Usage Billing", `rate_limits` back in status lines. Open: an `apiKeyHelper` or settings `env` with `ANTHROPIC_API_KEY`/`ANTHROPIC_AUTH_TOKEN` outranks it (API billing label again); Linux/WSL2 not run by hand.
- F53 — 2026-11-22: Claude's exit line `claude --resume ID` runs unsandboxed: the claude preset gives each new interactive session its own `--session-id`, and sandboxai prints `sandboxai run [flags] claude --resume ID` (or `--continue`) after Claude exits.
- F54 — 2026-11-22: OpenCode 2.3's `--standalone` server listens on a local port (no mode without it); on macOS a run with local ports off stops before start with the fix (`--allow-local-ports` / `allow local-ports`), never turned on by the preset (ADR 0013); smoke checks the preset end to end. Open rest: G18.
