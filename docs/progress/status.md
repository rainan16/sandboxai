# Status

Last updated: 2026-12-15. Snapshot only: open items in `gaps.md`, reasons in `../adr/`, history in git.

## Goal
1. srt on macOS with sandboxai as the wrapper. **Done.**
2. Linux and WSL2 (srt bubblewrap path). **Done** (CI on Ubuntu 24.04/26.04; WSL2 on a real Ubuntu 22.04 host).
3. Later: native Windows (srt Windows backend, alpha, P1).

## Where things stand
- **Engine:** srt 0.0.83 pinned (Node + ripgrep; Linux also bubblewrap >= 0.5, socat and `which`, which srt finds its tools with). Claude Code tested with 2.1.311 (`policy.ClaudeTestedVersion`; older → `doctor` warns); 2.1.323 runs too, but refuses repo-root settings hidden by a subfolder start (F50: warning); 2.1.331 refuses a missing settings file that is `/dev/null` inside on Linux (F55: the preset creates it with `{}`, also `.mcp.json`). Code is srt-only (other backends in `misc/removed-non-srt/`).
- **Escape tests:** macOS 65/65, Linux 61/61 (`doctor --test`). CI: `make check` and Linux escape tests on every PR and push to main (ubuntu-24.04/26.04; Arch and Fedora containers, `escape-distro`); macOS escape tests manual (`gh workflow run ci`); herdr by hand (`herdr.sh`).
- **Isolation:** home hidden except workdir + grants (also the account home under another `HOME`); credential deny list, also below every grant (only a grant of the denied path itself opens it for reading, in red, F63); scrubbed env; keys injected by our proxy on routes (`NAME.sandboxai.internal` → srt proxy → our `parentProxy`, per-run token). One validation for flags, saved config and policy files (`Policy.Validate`: no `/`, home or parents, symlinks resolved, no wildcards, no secret-looking env names).
- **Linux/WSL2:** preflight (kernel, arch, bwrap + namespace probe, socat, `which`, srt, Node, ripgrep; missing seccomp helper blocks the run); seccomp helper pinned. Ubuntu 24.04+: `doctor` names srt's userns sysctl (25.04+: also Ubuntu's bwrap profile off; ADR 0015). WSL2 hides `/mnt`, `/run/WSL` and drive mounts. Differences from macOS: local ports refused, all Unix sockets blocked, home writes discarded (P6, P7).
- **Network:** allow list (ports 443/80 unless an entry names one); private ranges refused, also behind NAT64; denials answer 403 `blocked by sandbox policy`. Strict mode (off by default, ADR 0012) refuses provider-side web tools. Local ports opt-in, macOS only (ADR 0013).
- **Saved allowances:** `~/.config/sandboxai/config.json` via `sandboxai allow`, add-only, hidden from the agent. Repo config never auto-loaded.
- **Sandbox note** (ADR 0011): presets tell the agent hosts, folders, block messages and the `sandboxai allow` fix; Claude also learns which settings files are read-only.
- **claude preset:** credential order `ANTHROPIC_API_KEY` > `CLAUDE_CODE_OAUTH_TOKEN` > token saved by `sandboxai login claude` > host login; never refreshed by sandboxai (ADR 0005). Inside, subscription credentials show as a subscription (placeholder in `CLAUDE_CODE_OAUTH_TOKEN`; status lines get session usage, F52). Banner and `doctor` show expiry; mid-run expiry → 403 with the fix. Own config via `CLAUDE_CONFIG_DIR=~/.claude` (host `~/.claude.json` hidden, MCP synced in). Settings read-only inside: change them on the host. On exit it prints the sandboxed resume command after Claude's own `claude --resume` line (F53). In herdr 0.9.5+ sandboxai reports that command, so a herdr restart resumes the pane inside the sandbox; macOS: state and notifications from herdr's screen detection; Linux/WSL2: srt's own session hides Claude from herdr, so sandboxai holds the pane as `sandboxai` and passes Claude's state from hooks it adds (F14; `doctor` checks herdr; `herdr.sh` tests it against a herdr server of its own).
- **opencode preset** (ADR 0016): anthropic, openai and GitHub Copilot routes; own data/state/cache; `--standalone` on every command; on macOS it needs local ports (refused with the fix when off, F54). Not yet: interactive TUI with a working key (F34), other providers (F31).
- **Agent binaries:** an agent in the hidden home (native Claude, npm, a version manager install) starts read-only through its own link. A version manager shim on PATH (mise, asdf, volta, pyenv, rbenv, nodenv, goenv) is resolved on the host with `MANAGER which NAME` (in /, global version); never when the shim, the manager, its config/plugin folders or the tool are sandbox-writable (F59). Open: other tools under a manager stay hidden inside.
- **Shells** (`run bash|zsh`): own rc/history, private `TMPDIR` and `XDG_RUNTIME_DIR`.
- **git files host git trusts** (G28): existing `commondir`, `config.worktree`, `info`, alternates and submodule hooks are deny-write; a new `commondir`, submodule config changes and planted gitlinks are reported in red right after the run. Open: host git running in the repo during the run; a run that ended unseen (closed terminal) shows no warning.
- **git:** host `user.name`/`user.email` and global ignore via a per-run `GIT_CONFIG_GLOBAL`; `~/.gitconfig` hidden. Push/fetch per allowed repo through a git route with the host's `git credential fill`; deletions and force pushes refused; real pushes verified on GitHub and GitLab (ADR 0018). A push runs that repo's CI: warning, docs say keep CI secrets protected (F51 won't fix).
- **doctor:** checklist per requirement, Claude version/auth/expiry, unknown model IDs, settings-secret warnings, strict mode, Linux mount-point files left by a killed run (F57, `--fix-leftovers` removes them); inside a sandbox it only says it checks the host.
- **Output:** warnings in `run` and `doctor` bold yellow, `doctor` failures and escape-test FAILs bold red (terminal only, off with `NO_COLOR` and on Windows). A run started below a hidden git repo root warns with the `cd` fix (F50); agent config reached through a symlink the agent can write (project or `~/.claude`) warns in run and `doctor` (G27).
- **Releases:** `make release` on a Mac → `release.yml` (darwin + linux tarballs, checksums); SemVer `X.Y.Z` (no alpha tags since 0.2.0); 0.x are GitHub pre-releases (ADR 0019); asset names version-free (`sandboxai_OS_ARCH.tar.gz`, P5); unsigned, with build provenance (`gh attestation verify`). Repo public on github.com/rainan16/sandboxai.
- **User's real config:** strict mode off (sandboxed Claude can use web search).

## Next steps (in order)
0. **After going public:** release 0.6.2 (first one with version-free assets; 0.6.1 was cut before P5 merged); decide whether the macOS escape tests run on every PR (free on public repos).
1. **G29 (High):** the claude preset exposes the host's `~/.claude.json` backups (`~/.claude/backups/`, MCP env/headers) and other projects' transcripts; then G30 (new Claude project files) and G31.
2. **herdr (F14):** Linux done (PR #27, #28 merged); `herdr.sh` on macOS before the next release.
3. **G28 rest (follow-up):** see the G28 row in gaps.md (writable grants, `.git` link, walk limits, warning after a closed terminal).
4. Longer real `run claude` session (incl. a push).
5. Keep CI green; macOS escape tests by hand after srt or Claude bumps. srt bump: `SrtVersion`, the CI npm lines and `SRT_VERSION` in the three `linux/Containerfile*`.
6. Presets: opencode TUI with a working key (F34), more providers (F31); then codex (incl. `Instruct`, strict-mode tool check G17).
7. WSL2 left: interactive TUI in herdr/Windows Terminal, npm claude under nvm (F38), Ubuntu 24.04 WSL2 (P9). Then README Linux Quick Start.
8. Later: native Windows (P1); interactive approval and audit log (F3); keychain secrets (F1); microVM (P3).

## Packaging
- Now: srt unbundled (npm + Node). Later: pre-bundle srt so users need no Node (ADR 0002, 0010).

## Open questions
- None. Decided: `parentProxy` route over srt mask mode (ADR 0010); no Claude OAuth refresh by sandboxai (ADR 0005); private ranges blocked by default (opt-in if corporate hosts need it).
