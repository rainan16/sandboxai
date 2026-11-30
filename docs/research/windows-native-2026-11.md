# Native Windows: what srt offers and what sandboxai needs (2026-11-30)

Research snapshot before planning gap P1. Open items are tracked in `../progress/gaps.md`.
Checked: srt 0.0.83 (pinned; upstream `main` is at this release), its installed source
(`dist/sandbox/windows-sandbox-utils.js`, `sandbox-manager.js`, `cli.js`, `vendor/srt-win`),
README "Windows (alpha)" section, open issues and PRs on github.com/anthropics/sandbox-runtime.
Constraint (user, 2026-11-30): **WSL2 cannot be assumed on Windows**; native Windows must stand
on its own, so "use WSL2" is not a fallback in docs, warnings or design.

## How srt sandboxes on Windows (default backend `srt-win`)
- **Install, once per machine:** `srt windows-install` (self-elevates, one UAC prompt). Creates the
  local account `srt-sandbox` and group `sandbox-runtime-users` (password DPAPI-encrypted in
  `HKLM\SOFTWARE\sandbox-runtime`) and machine-wide WFP filters. A new setup version forces a
  re-install. `windows-uninstall` removes it (leaves `%ProgramData%\sandbox-runtime`).
- **Run:** broker → `CreateProcessWithLogonW` → runner as `srt-sandbox` → child under a
  write-restricted token (always on) in a kill-on-close job, via `cmd.exe /d /s /c` (no other shell
  from the CLI). Child gets the sandbox account's own `USERPROFILE`, `TEMP`, `APPDATA`, `HKCU`.
  `srt-win exec` watches its caller; if the caller dies, the command tree is killed (exit 26).
- **Network:** WFP at `ALE_AUTH_CONNECT_V4/V6` keyed on the sandbox SID: permit loopback ports
  60080–60089 (srt's proxies), block the rest. srt's JS proxy runs as the user outside the fence, so
  `parentProxy` (our key injection) should work; not tested on Windows. `NO_PROXY` is dropped, so
  localhost goes through the proxy. Each session takes one port of the range (≈10 sessions/machine,
  inferred).
- **Files:** additive inheriting NTFS ACEs. `allowWrite` → MODIFY (no `FILE_DELETE_CHILD`),
  `allowRead` → READ|EXECUTE, `denyRead`/`denyWrite` → DENY plus `FILE_DELETE_CHILD` deny on the
  parent. **Reads are not an allow list**: whatever `Users`/`Everyone` can read (`C:\ProgramData`,
  other drives) is readable. Paths compared after resolving links, junctions, 8.3 names and case.
  Per-command `allowRead`/`allowWrite` throw; only per-command denies work.
- **Profile read grant** (default at install, narrowed in 0.0.82, #767): a fixed list of tool
  folders (`%LOCALAPPDATA%\Programs`, `%APPDATA%\npm`, nvm/fnm/Volta, `.cargo`, `go`, …) plus
  `.npmrc` and `.gitconfig`. Always denied: `.claude`, `.ssh`, `.aws`, `.config\gh`,
  `.git-credentials`, browser and password-manager profiles, Windows `Credentials`/`Vault`/`Protect`,
  registry hives, `%LOCALAPPDATA%\Packages`. The grant is per machine: any sandboxed session of any
  local user can read it. A session's own `denyRead` applies on top (so `.gitconfig`/`.npmrc` can be
  hidden per run). `--skip-profile-grant` makes nothing in the profile readable.
- **Working folder:** a cwd or grant that is the profile, `AppData`, or above any protected path is
  refused (`profile_exclusion_read_grant`). A project folder inside the profile is fine.
- **Write grants are kept** on `allowWrite` roots after the run (granting a big tree is slow), until
  `srt-win acl forget`. Any sandboxed session can read a kept root; only sessions given the root can
  write it. Files written inside are likely owned by `srt-sandbox` (unverified).
- **Local ports:** `allowLocalBinding` must match the install (`--allow-loopback`); one mode per
  machine, a mismatch refuses the session (`wfp_loopback_mismatch`). Not switchable per run.
- **Requirements:** Node ≥ 22.12, bundled `srt-win.exe` (x64, arm64), VC++ Redistributable (#785),
  Secondary Logon service running, an interactive session (session 0 / SSH fails, #870). ripgrep not
  needed on Windows. Minimum Windows build not stated (reporters: Win 11 26200+).

## Gaps and holes (srt-win), with upstream state
| Item | Effect for sandboxai | Upstream |
|---|---|---|
| No TTY support | Interactive `claude` / OpenCode TUI likely impossible; `-p` / `run` should work | `--tty` #77 open since 2026-03 |
| stdin not forwarded | Piped input and stream-json fail | #623 open, fix PR #648 open (#724 merged, did not close it) |
| No caller env for the child: only PATH, PATHEXT, proxy vars, `GIT_CONFIG_*`, mask sentinels | Placeholders, `ANTHROPIC_BASE_URL`, `CLAUDE_CONFIG_DIR`, `set_env` must go into the `cmd /c` string (`set X=…&&`): fine for placeholders, never for secrets | #772 open |
| No mandatory write denies on Windows (`DANGEROUS_FILES` only in macOS/Linux utils) | `.git/hooks`, `.git/config`, shell/agent config writable unless we deny them | PR #579 closed unmerged |
| `ren .git .git.bak` bypasses denies under a kept root | G28 after-run check must also catch renames | #840 open, fix PR #854 open |
| Proxy token on `srt-win exec` command line | Other local processes can read it; weakens the per-run token of ADR 0005 | fix PR #478 open |
| Not fenced: SMB (incl. own machine), `wsl.exe`/WSL service, DNS via Dnscache, named pipes, anonymous-token and deny-only-token sockets | Strict mode / allow list cannot promise "proxy only"; WSL part only where WSL is installed | WSL guard PR #852 open; pipes #559; tokens: by design |
| Schannel fails under the restricted token: `curl.exe`, `Invoke-WebRequest`, .NET/NuGet, winget, cargo | Those tools can't do HTTPS inside; git is forced to OpenSSL by srt | no workaround (README) |
| Writes outside `allowWrite` where `Authenticated Users` has modify | README says the write-restricted token closes it; verify | #402 open |
| NTFS alternate data streams (`file:stream`) and `\??\` paths bypass path checks | Our `Validate` must refuse such spellings | #837 open |
| `srt-win.exe` or cwd under the profile with `--skip-profile-grant` fails (`mapped_drive_cwd`) | Default npm global install (`%APPDATA%\npm`) is unreadable then | #871 open |
| One sandbox account and port range per machine | Shared machines: other users read kept roots and the profile grant | #834 open |
| Missing deny target gets an empty placeholder file left in the repo | Clutter in the project; check against F55-style handling | #657 open |

## MXC backend (experimental, `windows.backend: "mxc"`)
- OS-enforced BaseContainer via `@microsoft/mxc-sdk` (optional peer, Node 24+, needs a Windows build
  with the BaseContainer tier). No install step, no sandbox user, no ACL changes.
- Works: network fence (proxy only), reads on the system drive except the deny list, writes only in
  `allowWrite` + host temp, per-command grants, caller env passed through (#822).
- Limits: MSYS2 programs crash (Git Bash, `sh` git hooks; Claude would need its PowerShell tool);
  programs can open desktop windows; `tlsTerminate` and `allowLocalBinding` refused; `%TEMP%` and
  `%LOCALAPPDATA%` wiped per command; host file I/O stalls with parallel commands.
- Not reachable through the srt CLI: only the library's `spawnSandboxed()` (`wrapWithSandboxArgv()`
  throws). sandboxai would need a small Node launcher. No TTY documented either.

## Agents on native Windows
- **Claude Code:** native installer → `%USERPROFILE%\.local\bin\claude.exe` (versions in
  `.local\share\claude`); also winget, npm (same native binary). Config `%USERPROFILE%\.claude\`,
  `.claude.json`. Login is a plain file, `%USERPROFILE%\.claude\.credentials.json` (not Credential
  Manager), so our current non-macOS reader applies. Honors `CLAUDE_CODE_OAUTH_TOKEN`,
  `ANTHROPIC_BASE_URL`, `HTTPS_PROXY`, `CLAUDE_CONFIG_DIR`. Git Bash optional (PowerShell tool
  otherwise). Its own `/sandbox` does not run on native Windows (code.claude.com/docs/en/sandboxing).
  `.local` is **not** in srt's profile grant: sandboxai must `allowRead` Claude's install folder.
  Under `srt-sandbox` its home is the sandbox account's, so `CLAUDE_CONFIG_DIR` must point at a
  folder sandboxai grants.
- **OpenCode:** standalone zip, npm or Desktop installer; XDG-style paths on Windows too
  (`%USERPROFILE%\.local\share\opencode`, `~/.config/opencode`); honors `HTTP(S)_PROXY`.
  Upstream recommends WSL. The Copilot wrapper (`copilotWrap`, `/bin/sh -c`) can't run on Windows.
- **git:** Git Credential Manager stores in Windows Credential Manager; `git credential fill` must
  keep running on the host as the user (it already does). Inside: `http.sslBackend=openssl`.
- **Node** honors proxy env only with `NODE_USE_ENV_PROXY=1` (srt sets it).

## sandboxai code: what changes (audit of this repo)
`GOOS=windows` builds and vets; `backend.supported` refuses Windows today (fail closed, ADR 0004).
- **L:** srt settings mapping for srt-win (`internal/backend/srt.go`); Windows escape tests (all
  current ones are POSIX shell; consider one Go probe binary for every OS).
- **M:** Windows preflight in `doctor` (srt install state, VC++ runtime, Secondary Logon, loopback
  mode, profile grant); temp/state dirs reachable by the sandbox account (`MkdirTemp("/tmp")`,
  0600/0700 mean nothing on NTFS); stop without SIGTERM (`exec.go`); start srt as node + JS entry, not
  `srt.cmd` (cmd.exe quoting); Windows credential deny list (`policy.go`); `Validate` for drive
  roots, `C:\Users`, `C:\Windows`, UNC, ADS, `\\?\`, drive-relative `C:foo`; version-manager shims
  (nvm-windows, fnm, Volta, scoop); own `.git` deny-write including `hooks`/`config`; ACL cleanup
  (`srt-win acl forget`) policy; CI job (F6).
- **S:** default env list (`SystemRoot`, `ComSpec`, `PATHEXT`, `USERPROFILE`, `APPDATA`, …); preset
  match for `claude.exe`/`.cmd`; hidden input for `login claude` (uses `stty`); herdr off; sandbox
  note text for Windows; release zips (`release.yml`); help text on signals.

## Open decisions
1. Accept the alpha srt-win engine with the holes above, behind a clear warning (no WSL2 fallback),
   or wait for upstream (#77, #772, #579/#854, #478)?
2. Scope of the first version: one-shot runs only (`claude -p`, `opencode run`), interactive refused
   with a clear message until srt has a TTY?
3. Profile grant: require `--skip-profile-grant` (srt and agents installed outside the profile or
   granted one by one) or accept the default grant and deny `.gitconfig`/`.npmrc` per run?
4. srt-win vs MXC (MXC: no install, env passes, but Git Bash breaks, newer Windows only, Node
   launcher needed).
5. Config location on Windows: `%APPDATA%\sandboxai` or the current `~/.config/sandboxai`.
6. Kept write grants: leave them (fast, readable by other sandboxed sessions) or `acl forget` after
   each run (slow on big trees).

## Spike before planning (real Windows host, no WSL)
1. `npx @anthropic-ai/sandbox-runtime@0.0.83 windows-install` (try with and without
   `--skip-profile-grant`).
2. `srt -c "set CLAUDE_CODE_OAUTH_TOKEN=…&& claude -p hi"` with sandboxai's proxy as `parentProxy`.
3. Interactive `claude` and `opencode`: does a TUI work at all? stdin?
4. Owner and ACLs of project files after a run; kept grant listed by `srt-win user status`.
5. From inside: write `.git\hooks`, `ren .git`, read `%USERPROFILE%\.gitconfig`, `curl` a blocked
   host, `\\localhost\c$`.
6. Same steps with `windows.backend: "mxc"` through a small Node launcher, if the build supports it.
