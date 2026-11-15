# Status

Last updated: 2026-11-15. History: `log.md`. Gaps: `gaps.md`. Decisions: ADR 0010 (srt), 0012 (strict mode), 0013 (local ports), 0014 (AppArmor policy).

## Current goal: srt as the engine, Mac first, then Linux/WSL2
1. Run Anthropic srt (`@anthropic-ai/sandbox-runtime`) on macOS with sandboxai as a wrapper. **Done.**
2. Then Linux and WSL2 (srt Linux path). **Linux done (Docker-verified 2026-11-15); real WSL2 host not yet tested.**
3. Later: native Windows (srt Windows backend, alpha).

Mac milestone (reached 2026-11-14):
- `sandboxai doctor` passes;
- `sandboxai run claude` starts Claude Code under srt: workdir writable, ~/.ssh unreadable, no secrets in env, real API key never in the sandbox, unknown domain denied;
- `sandboxai doctor --test`: 36/36 escape tests pass on the host (verified 2026-11-15).
- Home directory hidden from reads except workdir + granted paths (G1, 2026-11-14).
- Strict mode available (off by default): model API server-side web tools blocked on request (G17, ADR 0012, 2026-11-14).

## Where things stand
- Linux backend (2026-11-15): srt bubblewrap path, same `srt` backend. `doctor --test` 29/29 in Docker (Debian 12, Node 24, bwrap 0.8.0, socat 1.7.4, arm64); CI `escape-linux` on every push/PR. Release builds linux arm64/amd64 tarballs too.
  - Preflight rows: kernel (WSL1 refused), arch (amd64/arm64: srt's seccomp filters), bubblewrap >= 0.5, `namespaces` (probe: bwrap, then bwrap -> shell -> seccomp helper like srt), socat, srt, Node, ripgrep. A missing seccomp helper blocks the run (srt would run without its Unix-socket filter).
  - srt's seccomp helper is pinned in srt's settings (`seccomp.applyPath`): the root-owned copy if installed, else the one in srt's npm package (found through the srt link, else `npm root -g`; must be srt 0.0.83).
  - Ubuntu 24.04+ (most WSL2): AppArmor restricts user namespaces. `sandboxai doctor --apparmor-install | sudo sh` copies the helper to root-owned `/usr/local/libexec/sandboxai/srt-0.0.83/` (sha256 pinned: `backend.SeccompHelperSHA256`) and loads `/etc/apparmor.d/sandboxai`: four profiles, bwrap and the helper may use namespaces and capabilities, what they start may not. The machine-wide sysctl stays the fallback. **Not yet passed anywhere.** CI `escape-linux` runs on ubuntu-24.04 (no bwrap profile shipped) and ubuntu-26.04; `escape-ubuntu-vm` on 25.04. **25.04+ ship Ubuntu's `bwrap-userns-restrict`, the install refuses there (confirmed in CI 2026-11-15; 26.04 is the current LTS and `ubuntu-latest`).** **CI 2026-11-15: the policy fails on 24.04 too (no_new_privs blocks the profile switch); no AppArmor-only fix found. Direction pending (gaps P9).** P9.
  - WSL2: `/mnt`, `/run/WSL` and all drive mounts (from `/proc/mounts`) hidden by default policy; drives, `/mnt` and Windows profiles refused as workdir/grant; detected by kernel name or interop markers. Not yet run on a real WSL2 host (P2).
  - Differences from macOS: local ports refused (srt ignores `allowLocalBinding`, P6; `allow local-ports` refuses, `doctor` FAILs on a saved one); all Unix sockets blocked by seccomp; hidden home is a writable tmpfs, writes discarded on exit (P7). The sandbox note has a Linux variant that says so.
- Toolchain: srt **0.0.83** pinned (with it the seccomp helper hashes, `backend.SeccompHelperSHA256`; a test fails when they no longer match the installed srt) (`npm i -g @anthropic-ai/sandbox-runtime@0.0.83`). Mac: ripgrep 15.2.0, Node 24.10, Go 1.26.4. Linux: bubblewrap >= 0.5, socat. Claude Code tested with 2.1.311 (`policy.ClaudeTestedVersion`; older → doctor warns, never blocks).
- `srt` backend (macOS default): scrubbed env (W1), key route via parentProxy (W2), credential deny list (W3), generated settings (W4), preflight (W7), `doctor --test` (W11).
- Key route under srt uses the fake host `http://NAME.sandboxai.internal` (loopback URLs cannot go through srt's parentProxy).
- CLI: `sandboxai run [flags]` without a command runs `claude`; bare `sandboxai` prints usage. Run flags go before the command, everything after it is passed to the command (`run --dry-run claude`, not `run claude --dry-run`).
- Saved allowances: `~/.config/sandboxai/config.json` (allow_net/read/write, env, allow_web_search, allow_local_ports, strict), loaded on every run, edited with `sandboxai allow [rm] net|read|write|env VALUE...` / `allow list`. Only adds access. Agent can't read/write it (Deny list).
- One check for flags, saved config and `--policy` files (`Policy.Validate`): domains `example.com` / `*.example.com` (`*gitlab.*` rejected); workdir and paths absolute and not `/`, `$HOME` or a parent of it (starting from `~` is refused, it would make home writable); on WSL2 also not `/mnt`, a Windows drive or a Windows profile; env names and `set_env` keys that look like secrets (`*_TOKEN`, `*_KEY`, …) rejected (hard block, no override), use `--secret`. A policy file cannot drop `deny`, `deny_write` or `hide_read`.
- Strict mode (ADR 0012, off by default): `sandboxai strict on|off` / `--strict`; the proxy refuses model API requests that use server-side web search, web fetch or the MCP connector, which bypass the host allow list (G17). `sandboxai allow web-search` / `--allow-web-search` re-enables search.
- Local ports (F27, off by default): `sandboxai allow local-ports` / `--allow-local-ports` sets srt `allowLocalBinding`: dev servers can listen and the host can open them; the agent can then also connect to any localhost port (host services). Strict mode turns it off even when allowed (`Policy.LocalPorts`, ADR 0013). macOS only: Linux refuses it (P6). The sandbox note tells the agent which case applies. Other hosts stay blocked. Remaining risk with it on: G18.
- Signals: in a terminal, Ctrl-C goes to the sandboxed command (sandboxai ignores it while the command runs); outside the terminal's foreground (no terminal, CI, background job, `timeout -s INT`) SIGINT stops the run like SIGTERM/SIGHUP, which stop srt gracefully and remove the per-run dirs. A run stopped by a signal sent to sandboxai exits 128+N (130, 143) unless the command exits with its own code; a Ctrl-C typed in the terminal exits 0 (srt, F30). The foreground is checked per SIGINT, so `bg`/`fg` work. `--dry-run` reads no secret.
- Blocked hosts and folders read as policy, not outages: the sandbox note, `policy.SandboxNote` (agent-neutral, built per run: allowed hosts, writable and read-only folders, what a block looks like (403 / `EPERM`), local ports and strict mode state, `sandboxai allow net HOST` / `allow read|write PATH`, pointer to `sandboxai help` when the binary is readable inside), delivered per preset via `Agent.Instruct` (ADR 0011). Claude: `--append-system-prompt` (not for `claude` subcommands). OpenCode: with its preset. Shells and `-- CMD`: none (`sandboxai help` works inside when installed outside home), so Node `fetch` there still reports a block as `fetch failed` / `ENOTFOUND` (it drops the 403 and reason; no network-level fix without TLS interception). Allow-list changes need a restart. Our proxy answers denials and internal addresses with 403 `blocked by sandbox policy` + `X-Proxy-Error: blocked-by-sandboxai-policy` (internal address was 502).
- `doctor`: checklist per requirement (ok/FAIL, version found, fix; Linux rows above), Claude version + auth mode (API key or login), settings-secret warnings, saved-allowance count, strict mode on/off, ends with `ready` / `not ready` (exit 1).
- `run claude` (W5): subscription (OAuth) token read from the host Keychain and injected by our proxy; API key route if `ANTHROPIC_API_KEY` is set. `~/.claude` writable except settings/hooks/skills/plugins. Interactive TUI works (srt `allowPty: true`).
- Claude state persists across sandboxed runs in the sandbox's own global config `~/.claude/.claude.json` (`CLAUDE_CONFIG_DIR=~/.claude`), seeded from the host `~/.claude.json` on the first run, host-owned keys (account, caches) refreshed each run, MCP servers synced host → sandbox (remote servers' `headers` added by our proxy on the host, G16; stdio servers with `env` stay on the host), never synced back. The host file is hidden inside, so the agent cannot plant MCP servers or trust flags that the host acts on (G15). `~/.claude/.config.json` (legacy host config) is deny-write.
- By design: agent settings are changed only on the host (settings.json read-only inside). Fullscreen TUI: on the host Claude Code turns it on via a rollout flag, which reads as off inside (nonessential traffic disabled), so the classic renderer is used and its last frame stays on screen after exit. Fix: `"tui": "fullscreen"` in host `~/.claude/settings.json`, or `CLAUDE_CODE_NO_FLICKER=1` on the host (passed through by the claude preset). Known limit: inside herdr the last frame still stays on screen (gaps F14).
- `run bash` / `run zsh` (shell presets): rc files and history come from `~/.local/state/sandboxai/shell/` (rc read-only inside, edit on the host); real `~/.zshrc`/`~/.bashrc` stay hidden. Each run gets a private writable `TMPDIR` and a private `XDG_RUNTIME_DIR` for Unix sockets (both removed on exit; sockets only there, F17). `mktemp` without `-p` fails (gaps F16).
- No token refresh by sandboxai: expired host login → run `claude` once outside the sandbox.
- `make check` (gofmt, staticcheck, vet on darwin/linux/windows, tests with -race) passes, locally and in CI (Linux, every push/PR). Escape tests in CI: macOS, manual runs only (cost).
- Code is srt-only: bwrap, wintoken, microvm, Linux socket bridge, `/r/NAME` proxy path, `--isolation`/`--backend` flags removed (backup `misc/removed-non-srt/`).
- Git: pushed to https://github.com/rainan16/sandboxai (private, `main`, 2026-11-14). Repo review 2026-11-14 done (validation, signals, cleanups) and strict mode added; details in `log.md`.
- Releases: `make release RELEASE=X.Y.Z[-alpha.N]` (Mac: check, escape tests, README version bump, commit, tag, push) → tag `v*` → `.github/workflows/release.yml` (Linux only: `make check`, cross-compiled darwin arm64/amd64 tarballs + `checksums.txt`, `-` in tag = pre-release). Pre-releases `v0.1.0-alpha.1`, `v0.1.0-alpha.2`, `v0.1.0-alpha.3` (2026-11-15; alpha.3 = local ports + proxy token, end to end verified). Binaries unsigned. Escape tests run on a Mac before tagging, not in the workflow.
- Real config (`~/.config/sandboxai/config.json`): strict mode still off, so sandboxed Claude can still use web search; `sandboxai strict on` to block it.

## Next steps (in order)
0. **When the repo goes public: do gaps P5 first** (version-free README release links, drop the README bump from `make release` and its check from `release.yml`). CI fails on public until done; provenance and free macOS runs start then.
1. Longer real session with `run claude` (first findings: state saves fixed, settings host-only; resume hint prints on exit).
2. Keep CI green: `make check` and the Linux escape tests (`escape-linux`, AppArmor policy installed) per push/PR; run the macOS escape tests by hand (`gh workflow run ci`) after srt or Claude bumps. **P9: make the install work next to Ubuntu's bwrap profile (25.04+, 26.04 LTS); 24.04 job must pass.** srt bump: update `SrtVersion`, `SeccompHelperSHA256`, the CI npm lines.
3. Presets: codex, opencode (incl. `Instruct` for the sandbox note; check their providers' server-side tools for strict mode, G17).
4. WSL2: run `sandboxai doctor --test` on a real WSL2 host (Linux backend done; P2). Then README Linux Quick Start polish.
5. Later: native Windows on srt (alpha, P1).
6. Later: interactive host approval, audit log, keychain secrets, microvm.

## Packaging (decided 2026-11-14)
- Step 1: srt unbundled (npm + Node), to get everything working and learn how srt works.
- Later: pre-bundle srt so users don't need Node (restores the spirit of ADR 0002).

## Open questions
- srt mask mode (MITM CA) vs our parentProxy key route? Current pick: parentProxy.
- Should sandboxai refresh an expired Claude OAuth token itself? Current pick: no.
- ~~Block private ranges (RFC1918/VPN) by default or prompt?~~ Blocked by default (2026-11-14); add an opt-in if corporate hosts need it.
