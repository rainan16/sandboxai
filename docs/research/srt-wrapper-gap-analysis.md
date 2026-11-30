# srt as the engine — what sandboxai still has to add (2026-11-14)

Research snapshot. Open items are tracked in `../progress/gaps.md`.

New goal (user, 2026-11-14): step 1 = run Anthropic srt on the user's Mac with sandboxai as a wrapper; step 2 = Windows / WSL2.
srt checked: github.com/anthropics/sandbox-runtime (repo moved from anthropic-experimental), README ~Oct/Nov 2026, v0.0.81 (Oct 20 2026), still "Beta Research Preview".

## What srt already does (drop from sandboxai)
- macOS Seatbelt (sandbox-exec, generated profile), Linux/WSL2 bwrap + netns + seccomp, Windows alpha (srt-sandbox user, WFP, NTFS ACEs).
- FS: reads allowed by default + denyRead/allowRead; writes denied by default + allowWrite/denyWrite (deny wins). Corrected 2026-11-30 (F63, ADR 0008): on reads the more specific rule wins (a grant of the denied path itself opens it); on Linux an exact allowWrite beats a glob denyWrite (not a literal one).
- Mandatory write denies even under allowWrite ["."]: .bashrc/.zshrc/.profile etc, .gitconfig, .gitmodules, .git/hooks, .git/config, .mcp.json, .vscode, .idea, .claude/commands, .claude/agents. → closes our gap G2.
- Network: HTTP + SOCKS5 proxy, allowedDomains/deniedDomains (wildcards, :port), resolved-address check against local/metadata IPs, deniedResolvedAddresses. Wildcards only as a leading `*.` with at least two labels after it (`isValidDomainPattern`); `*gitlab.*`, `*.com`, `*` are rejected. A blocked host gets `403 host is not on the allow list` + `X-Proxy-Error: blocked-by-allowlist` (checked 2026-11-14).
- Credentials: `credentials.envVars` / `credentials.files`, mode `deny` or `mask` (sentinel in sandbox, real value swapped in at proxy for `injectHosts`). Mask needs `network.tlsTerminate` (MITM CA) unless `allowPlaintextInject`. macOS: files can only be denied, not masked. Issue #714: masked values are also substituted in request bodies → an injectHost that stores input can echo the real key back.
- Invalid settings file → exits with error (no silent fallback). Violation log store on macOS (library), `--debug`.
- `srt --control-fd` live config updates; `srt proxy` with external decider; library ask-callback for unknown hosts.

## Gaps sandboxai must implement (wrapper)
| # | Gap in srt | sandboxai does | Req |
|---|---|---|---|
| W1 | No env allow list: on mac/Linux only listed credential vars are withheld (deny list); everything else is inherited — **verified on Mac 2026-11-14 (srt 0.0.83): FAKE_SECRET_TOKEN and a Claude Code session token visible inside** | Start srt with a scrubbed env (allow list: PATH, HOME, TERM, LANG, USER, SHELL, TMPDIR + --env) | 3 |
| W2 | Key protection needs MITM (tlsTerminate) and leaks via body substitution (#714) | Keep our `/r/NAME` key-injection proxy as srt `parentProxy` (no TLS interception, ADR 0007); agent gets placeholder + base URL. Verify parentProxy shape | 3 |
| W3 | No built-in credential deny list | Default denyRead: ~/.ssh, ~/.aws, ~/.config/gh, ~/.gnupg, ~/.npmrc, ~/.netrc, ~/.docker/config.json, ~/.git-credentials, ~/Library/Keychains, browser profiles, shell history, project .env* | 3 |
| W4 | Config is JSON only, no per-run flags | Translate `--allow-read/--allow-write/--allow-net/--secret/--env` + policy file into a temp srt settings file (0600, outside workdir) | 4 |
| W5 | No agent presets | `sandboxai run claude|codex|opencode`: config dirs, API domains, OAuth hosts | 4 |
| W6 | Config trust: srt will read whatever --settings points to | Security settings only from user-global config; repo config can only narrow | 3 |
| W7 | Fail-open risk in callers (Claude Code fails open unless failIfUnavailable) | Preflight: pinned srt version, sandbox-exec, ripgrep, Node ≥22.12; refuse to run otherwise | 3 |
| W8 | Install: npm + Node + ripgrep | `sandboxai doctor` checks/prints install commands; later `sandboxai setup` (`npm i -g @anthropic-ai/sandbox-runtime@PIN`, `brew install ripgrep`) | ease |
| W9 | No interactive host approval in CLI (library callback only) | Later: `srt proxy` external decider or `--control-fd` → TUI prompt once/session/always | 4 |
| W10 | No audit log / `why` | Later: JSONL from our proxy + srt violations | ease |
| W11 | Escape tests | `sandboxai doctor --test`: write outside, read ~/.ssh, env dump, direct egress, .git/hooks | 3 |
| W12 | A block is only explained in the 403 status line and header; Node `fetch` ignores `HTTPS_PROXY` (→ `fetch failed` / `ENOTFOUND`), with `NODE_USE_ENV_PROXY=1` → `Request was cancelled.`; the agent can't tell policy from outage (added 2026-11-14) | Agent-neutral `policy.SandboxNote` delivered per preset (`Agent.Instruct`; Claude: `--append-system-prompt`); our proxy's own denials say `blocked by sandbox policy`. ADR 0011 | ease |
| W13 | `allowLocalBinding` is all-or-nothing on macOS: bind/accept on any local port and connect to any localhost port, no loopback-only bind or sandbox-owned-ports rule (added 2026-11-15, F27) | Off by default; opt-in `allow local-ports` / `--allow-local-ports`; strict mode forces it off (`Policy.LocalPorts`); sandbox note says which case applies; escape tests for both blocks. Remaining risk: gap G18. ADR 0013 | 4, 3 |

**Status on Mac (2026-11-14):** W1, W2, W3, W4, W7, W11 done in `internal/backend/srt.go` (W2 uses the fake host `NAME.sandboxai.internal`, see ADR 0010). W5 done for `claude` incl. subscription login and (2026-11-15) `opencode` (stored keys via `opencode auth export`; codex open). W6 mostly done: user-global `~/.config/sandboxai/config.json` (`sandboxai allow`, add-only, agent can't read it), no repo config auto-loaded; an explicit `--policy` can still widen (G10). W8 partly: `doctor` checklist prints the fix per missing requirement; `setup` open. W10 partly: agent-facing `why` via W12. W12 done for `claude` and `opencode`. W13 done (2026-11-15, opt-in). Open: W8 (`setup`), W9, W10 (audit log).

## Per platform: does each gap apply? (added 2026-11-14)
| Gap | macOS | WSL2 (srt Linux path) | Windows native (srt alpha) |
|---|---|---|---|
| W1 env allow list | Yes | Yes | **Mostly closed by srt**: child gets fresh env with only PATH + proxy vars (+ own USERPROFILE/HOME/APPDATA/TEMP). Still need: pass the vars the agent needs |
| W2 key without MITM | Yes | Yes (file masking works on Linux, still MITM) | Yes, harder: tlsTerminate needs CA in sandbox user's cert store; Schannel tools fail TLS anyway |
| W3 credential deny list | Yes; relative globs reach only srt's working folder (F63: repeated per grant) | Yes + Linux globs only match files existing at start; skipped globs hide nothing | **Partly closed**: profile read grant has a built-in credential-store exclusion list. Add ours on top |
| W4 easy flags | Yes | Yes | Yes + per-command allowRead/allowWrite not supported on Windows → grant at session start |
| W5 presets / W6 trust / W9 / W10 / W11 | Yes | Yes | Yes |
| W7 preflight | sandbox-exec, rg, Node | bwrap, socat, rg, Node, AppArmor userns (Ubuntu 24.04+), reject WSL1 | srt-win installed + version match (`srt_win_outdated`, `reinstall_required`) |
| W8 install | npm + brew | npm + apt | npm + one-time elevated `srt windows-install` (UAC) |

### New, platform-specific gaps
- **WX1 (WSL2): Windows interop escape** — WSL can run `*.exe` and reach `/mnt/c`. A Windows exe started from inside the bwrap sandbox runs on the Windows host, outside the sandbox. Not covered in srt docs → verify; mitigate: denyRead /mnt/*, hide /init + WSL interop binfmt / `WSL_INTEROP` socket, doctor test.
- **WX2 (Windows): known holes in srt alpha** — SMB and `wsl.exe` traffic not filtered by WFP; token-swapped / anonymous-token sockets not fenced (warned only); proxy auth token on command line; one shared `srt-sandbox` account per machine; write grants persist between sessions. sandboxai: document, warn in doctor, recommend WSL2 or microvm for untrusted runs.
- **WX3 (Windows): Schannel** — curl.exe, PowerShell web cmdlets, .NET/NuGet, winget, cargo fail inside sandbox. Presets must set OpenSSL backends (git http.sslBackend=openssl, Node/Python fine).
- Claude Code's own sandbox does not run on native Windows → sandboxai + srt is the only way to sandbox it there.

## Consequences for existing ADRs (done: ADR 0010, 2026-11-14)
- 0002: no longer zero-dependency (needs Node + srt + ripgrep). sandboxai stays a single Go binary.
- 0003: backend = srt on all platforms; microvm stays opt-in (later: 0003 superseded, microvm deferred, one engine per platform). Our seatbelt/bwrap/wintoken code becomes fallback/reference.
- 0006: srt handles the Linux socket bridge.
- 0007 (no TLS interception) kept by using W2 instead of srt mask mode.

## Mac milestone (step 1) — done when
1. `sandboxai doctor` passes on the user's Mac.
2. `sandboxai run claude` starts Claude Code under srt with: workdir writable, ~/.ssh unreadable, env has no secrets, real API key never in sandbox, unknown domain denied.
3. Escape tests pass.

## Open questions
- Use srt mask mode (simpler, MITM CA) or our parentProxy route (no MITM)? Current pick: parentProxy.
- ~~Claude Code subscription login~~ solved 2026-11-14: host reads the Keychain token, proxy injects it (see ADR 0005).
- WSL2 interop: can a sandboxed process launch Windows exes? (test first in step 2)
