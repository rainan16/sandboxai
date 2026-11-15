# Progress log

## 2026-11-15 — Blocked-request log tried and dropped (F3)
- Goal: "approve hosts after a run" (log blocked hosts, `sandboxai allow` offers them). Found: srt refuses hosts outside the allow list itself (same list as ours) and its CLI reports nothing (`SRT_DEBUG` only, on the command's stderr; ask callback library-only). Verified: `run -v -- curl https://example.org` → 403, no proxy log line.
- Built a partial version (proxy `OnBlock` hook → `~/.config/sandboxai/blocked.jsonl`, `sandboxai blocked`): worked and stayed unreadable from inside, but our proxy only sees internal addresses, strict-mode blocks and token-less requests; with strict mode off it logs almost nothing. Decision (user): code dropped, finding kept in gaps F3.
- Next for this feature: srt upstream request (report proxy denials on a file/fd), or our proxy as the only gate (`httpProxyPort`/`socksProxyPort`; srt then sends no token, G19 returns with local ports; ADR needed).

## 2026-11-15 — Ubuntu 24.04+: srt's documented sysctl, AppArmor policy removed (ADR 0015, P9)
- Decision (user): option 1. `doctor`'s `namespaces` fix under Ubuntu's restriction: srt's documented fix, permanent (`echo kernel.apparmor_restrict_unprivileged_userns=0 | sudo tee /etc/sysctl.d/99-srt-userns.conf && sudo sysctl --system`), with its cost (machine-wide, as on Debian/Fedora) and a link to srt's README, so it reads as an srt requirement, not a sandboxai one.
- Removed: `doctor --apparmor-install`, `apparmor.go` (profiles, install script), `RootHelper`, `SeccompHelperSHA256`, `owner_*.go`. Kept (`userns.go`): helper from the pinned srt package pinned in srt's settings, missing helper blocks the run.
- CI: `escape-linux` on ubuntu-24.04 and ubuntu-26.04 asserts the restriction is on, that `doctor` fails and names the fix, runs that exact fix, then the escape tests. `escape-ubuntu-vm` and its script removed (25.04 EOL, same as 26.04). Experiment branch `exp/p9-bwrap-profile` deleted.
- ADR 0014 superseded by 0015. Open: srt upstream issue (helper without a nested userns).
- CI: 24.04 passed (29/29 after the sysctl). 26.04 failed: with the sysctl off, Ubuntu's `bwrap-userns-restrict` still stacks `unpriv_bwrap` on bwrap's children (helper `setgroups` EPERM). `doctor` now adds disabling that profile (`/etc/apparmor.d/disable/` link + `apparmor_parser -R`; only with or after the sysctl), as one backticked command that CI extracts and runs.
- Verified in CI (run 43732570599): ubuntu-24.04 (sysctl only) and ubuntu-26.04 (sysctl + Ubuntu's bwrap profile off), each running the command `doctor` printed: `doctor` ready, 29/29 escape tests.
- Full CI run by hand on `8695df3` (run 43733291792): macOS 36/36, ubuntu-24.04 29/29, ubuntu-26.04 29/29.

## 2026-11-15 — AppArmor policy fails in CI on 24.04, 25.04, 26.04 (P9)
- 24.04 (no Ubuntu bwrap profile), our policy loaded: `bwrap: execvp true: Operation not permitted`. bwrap sets no_new_privs before exec; AppArmor then only allows stacking transitions, so `px` to `sandboxai-bwrap-child` is refused. The Docker test could not show this (no AppArmor).
- Experiment on ubuntu-26.04 (branch `exp/p9-bwrap-profile`): Ubuntu's `local/` hooks sending the helper to our profile: exec EPERM (same cause); `priority=1` profile flag: parser 5.0.2 rejects it; baseline: helper `setgroups` EPERM, nested bwrap denied (`unpriv_bwrap` blocks `sys_admin`) on stock 26.04 too.
- Result: no AppArmor policy can give srt's helper the capabilities for its nested userns without giving them to anything bwrap starts. Direction pending (gaps P9).

## 2026-11-15 — CI: Ubuntu's bwrap profile confirmed on 25.04 and 26.04; Linux jobs pinned
- First CI run with the policy: `ubuntu-latest` is 26.04 now (bwrap 0.11.1), so `escape-linux` hit the same conflict as the VMs and 24.04 was untested. All three: bwrap runs under Ubuntu's `bwrap-userns-restrict`, srt's helper inside it fails (`write /proc/self/setgroups: Permission denied`), `--apparmor-install` refuses (another profile names `/usr/bin/bwrap`). The VM job itself works (image check, boot, cloud-init, guest script).
- CI: `escape-linux` matrix ubuntu-24.04 (required) + ubuntu-26.04 (`continue-on-error` until P9's fix); `escape-ubuntu-vm` only 25.04. P9 Med -> High.
- Also fixed: `TestStrictAndWebSearch` expected `allow local-ports` to save on Linux, where it is refused since the Linux backend (failed only on Linux CI).

## 2026-11-15 — Review of ADR 0014 (AppArmor): kept; 25.04+ conflict; CI on 25.04/26.04
- Alternatives checked, all rejected: machine-wide sysctl (fallback only), Ubuntu's `bwrap-userns-restrict` (children get no capabilities, stacks on the helper's profile), `unconfined` + `userns` (bypass), setuid bwrap (helper still needs a profile), Landlock (second engine, hard requirement 5).
- Found: 25.04+ ship `bwrap-userns-restrict` in the `apparmor` package; our install refuses next to it. Candidate fix: AppArmor 4.1 `priority=` (unverified).
- CI `escape-ubuntu-vm`: Ubuntu 25.04 and 26.04 cloud images in QEMU/KVM on ubuntu-latest (26.04 moved to a hosted runner in the next entry) (`.github/scripts/escape-ubuntu-vm.sh`; image sha256 from SHA256SUMS; Node + srt copied from the runner), restriction asserted on, install script, `doctor`, `doctor --test`. `continue-on-error` until the conflict is fixed. 25.04 is EOL (2026-01); its image is still on cloud-images.ubuntu.com.

## 2026-11-15 — AppArmor policy for Ubuntu 24.04+ instead of the machine-wide sysctl (P9)
Result:
- `sandboxai doctor --apparmor-install` prints a root script (review, then `| sudo sh`; again after an srt upgrade). It copies srt's `apply-seccomp` into a root-only temp dir, checks it against `backend.SeccompHelperSHA256` (pinned per arch with `SrtVersion`), installs it as root-owned `backend.RootHelper` (`/usr/local/libexec/sandboxai/srt-0.0.83/apply-seccomp`), writes `/etc/apparmor.d/sandboxai` and runs `apparmor_parser -r`. `set -eu`: a failed step leaves the old policy.
- Policy: four profiles after Ubuntu's `bwrap-userns-restrict`. `sandboxai-bwrap` and `sandboxai-srt-seccomp` (the root copy) may use user namespaces and capabilities; what they start runs in `sandboxai-bwrap-child` / `sandboxai-srt-command` without either (`pix /**` lets the helper switch to its own profile; srt has bwrap start a shell, which starts the helper). No profile is unconfined.
- Refused: bubblewrap not root-owned, another profile in `/etc/apparmor.d` naming bwrap, a helper whose hash does not match.
- srt's settings pin the helper (`seccomp.applyPath`): the root copy if installed, else srt's package copy (srt link, else `npm root -g`; must be srt 0.0.83). Missing helper blocks the run on Linux (srt would run without its Unix-socket filter).
- Preflight `namespaces` row: probes bwrap, then bwrap -> shell -> helper with `SRT_ALLOW_NESTED_USERNS=0` like srt; under the restriction the fix names the script first, the sysctl second, then the kernel settings. "not checked (needs bubblewrap / srt / a supported arch)" instead of a wrong fix.
- CI `escape-linux`: asserts the restriction is on, runs the install script, then `doctor --test` (was: sysctl off).
- Checked: Ubuntu 24.04 `apparmor_parser` 4.0.1 parses the policy (exit 0); 24.04 ships no bwrap profile. Docker (no AppArmor): install with a stand-in parser pins the root copy, escape tests 29/29; tampered helper: no script, or `sha256sum` stops the script before install; second bwrap profile refused. **Not yet loaded or run anywhere: first real test is CI on the next push.**
- Remaining: bwrap's and the helper's own code act for any local caller (as with a setuid bwrap); what they start is confined.

How it got there (four `/code-review` rounds, two side notes):
- First version: `--apparmor-profile`, `userns` + `flags=(unconfined)` for bwrap and the package helper. Holes found: any program could get capabilities through bwrap; `SRT_ALLOW_NESTED_USERNS=1 apply-seccomp sh` (lifts the helper's own userns block) was a full bypass; with nvm or a user npm prefix the helper path was user-writable; `| sudo tee` emptied a working profile when generation failed, and a fixed `/tmp` file could be swapped; a missing helper only blocked under the restriction (fail-open).
- Smaller fixes on the way: pnpm/volta/asdf wrapper scripts (`npm root -g` fallback), helper path resolved through symlinks and version-checked, AppArmor quoting (`aaQuote`: `"`, `\` and glob characters; not Go's `%q`), `true` from PATH (NixOS), `doctor` no longer claims our profile made namespaces work, `srtFix` uses `srtPackage`.
- Side notes: the sysctl turns the protection off machine-wide (user: "is there another option?"; srt's README names a profile); the install must check the helper before copying it (pinned sha256).

## 2026-11-15 — Linux backend (srt bubblewrap path)
- `platform.Info.WSL` (0/1/2, from `/proc/sys/kernel/osrelease`); `backend.Select` takes darwin and linux, both srt.
- Linux preflight (`doctor` + every run): kernel (WSL1 refused, ADR 0004), arch amd64/arm64 (srt's seccomp filters), bubblewrap >= 0.5 plus a real namespace probe and the Ubuntu 24.04 AppArmor userns sysctl, socat, then srt/Node/ripgrep with Linux install hints.
- Settings: no `allowUnixSockets` on Linux (ignored, seccomp blocks all); WSL2 hides `/mnt` and `/run/WSL` (workdir under `/mnt/c` re-opened like one under home); local ports refused on Linux (P6).
- Escape tests per platform: Linux expects host localhost unreachable and all Unix sockets blocked, local ports refused; macOS keeps listen/Keychain/ports tests; WSL2 adds `/mnt/c` hidden and a copied `whoami.exe` that must not run. Writes into hidden home now pass if the host file is unchanged (`hostKept`): on Linux srt mounts home as a writable tmpfs, writes succeed inside and are discarded (first Docker run: 4 false FAILs).
- Verified: Linux 29/29 in Docker (node:24-bookworm, bwrap 0.8.0, `seccomp=unconfined` so bwrap can create namespaces; with Docker's default seccomp doctor reports the bubblewrap FAIL and run refuses); `run bash` with an allowed host works; macOS still 36/36.
- CI: `escape-linux` job; release: linux arm64/amd64 tarballs. New gaps P7 (Linux srt differences), P8 (banner before the refusal).
- `/code-review` fixes:
  - Sandbox note per platform (`Grants.Linux`/`WSL`): on Linux it describes the private localhost ("Connection refused"), blocked Unix sockets, hidden files as "No such file or directory", "Read-only file system", and home writes being discarded; it no longer suggests `allow local-ports`. WSL2 adds `/mnt` hidden and no `.exe`. `sandboxai help` lists the Linux messages.
  - `sandboxai allow local-ports` refuses on Linux (saved, it would make every run fail).
  - WSL2 detection also by `/proc/sys/fs/binfmt_misc/WSLInterop`, `/run/WSL` or `WSL_DISTRO_NAME`, so a custom kernel without "microsoft" still hides `/mnt` (was fail-open).
  - `/mnt` and `/run/WSL` move from the backend into `policy.Default` (`policy.WSLHidden`): the note, `helpInside` and policy files (cannot drop them) all see them.
  - Escape tests: Linux localhost/socket probes match "Connection refused" / "Operation not permitted" (not any nonzero exit); the local-ports refusal is a `refusalTest` that must fail with the refusal message, counted in the total.
  - Preflight: bwrap probe adds `--unshare-pid --proc /proc` (like srt) and runs once per process; Linux Node hint points to nodesource/nvm.
  - Verified again: Linux 29/29 (Docker), macOS 36/36.
- Second `/code-review` fixes (1–6):
  - WSL2: `/mnt`, a drive root, a drive's `Users` folder or a Windows profile (`/mnt/c/Users/NAME`, case-insensitive) is refused as workdir or grant, like `$HOME` (was: `cd /mnt/c/Users/me && sandboxai run` opened the Windows home).
  - WSL2 drives come from `/proc/self/mounts` (drvfs over 9p or virtiofs; `platform.WinDrives`), so wsl.conf `automount root=/` (`/c`, `/d`) is hidden too; `policy.WSLHidden(info)`.
  - WSL1 only for a release ending in `-Microsoft`; any other Microsoft kernel is WSL2 (a custom `…-microsoft-custom` was refused as WSL1).
  - `doctor` FAILs on Linux with saved local ports (every run would be refused); `strict off` warns.
  - `hostKept` always requires the host file unchanged; on macOS the write must also fail.
  - WSL escape tests: each drive must read as missing; the interop probe first runs the copied `whoami.exe` on the host (no interop there: reported, nothing to escape through) and fails if its output shows up inside.
  - Verified: Linux 29/29 (Docker), saved local ports → doctor FAIL; simulated WSL2 (`WSL_DISTRO_NAME`) refuses `--allow-read /mnt`; macOS 36/36. Not verified on real WSL2 (drive parsing and interop test covered by unit tests only).

## 2026-11-15 — SIGINT from scripts, signal exit codes
- A SIGINT sent only to sandboxai (`kill -INT`, `timeout -s INT`, CI cancel) was ignored while the command ran. Now ignored only when sandboxai is in the foreground process group of its terminal (`platform.InForeground`: `/dev/tty` + `TIOCGPGRP` vs `getpgrp` on darwin/linux, console attached on Windows); otherwise it stops the run like SIGTERM. (First version checked "stdin is a terminal": wrong for `timeout -s INT` / `&` from a terminal and for piped stdin; fixed after `/code-review`.)
- A run stopped by a signal exits 128+N (130 SIGINT, 143 SIGTERM, 129 SIGHUP) instead of whatever srt returned. srt exits 0 when a signal killed the command but passes a code the command chose (TERM trap → 7), so the command's own code (1–128) is kept; 0, >128 or an error become 128+N. Dry run also returns 128+N if a signal came during startup.
- Tests: `TestWatchSignals`, `TestIsForeground`. Real runs in a pty session: foreground `kill -INT` ignored (command ends normally, 0); background-group `kill -INT` → 130 at once; TERM → 143; TERM trap → 7. Without a terminal: `kill -INT` → 130, no leftover process.
- Second `/code-review`:
  - Foreground is asked per SIGINT (`watchSignals` takes a func), not once at start: `run bash &` then `fg` no longer ends the session on Ctrl-C; Ctrl-Z + `bg` + `kill -INT` stops it.
  - Help pointer in the note (`helpInside`): workdir counts as readable (`./bin/sandboxai run` from a project), checks the policy's `HideRead` instead of only home, resolves symlinks for home and grants too (`realPath`), and needs `sandboxai` on PATH to be the running binary.
  - Docs: a Ctrl-C typed in the terminal exits 0 (srt reports 0 for a killed command, new gap F30); 128+N only for signals sent to sandboxai.
- Third `/code-review` (fixes 4–5):
  - `helpInside` runs after the preset's `Setup` (counts its grants and denies) and honours `Deny` (wins even inside grants; glob entries skipped). Test `TestHelpInsideDeny`.
  - `help` counts as a help request only as the first word: `allow write help` saves a folder named `help` (was: printed usage, saved nothing).
- `/code-review` follow-up: sandbox note points to `sandboxai help` only if the binary is readable inside (`Grants.HelpInside`: outside home or below a grant); `allow`/`strict` go through `parseFlags` too and take `-h`/`--help` anywhere (`allow net -h`); `TestSubcommandHelp` captures stdout and checks for `Usage:`.
- README usability row, `help` (signals, exit codes), status updated.

## 2026-11-15 — help for agents
- `help` gains Defaults (files/network/env), "When something is blocked" (403/EPERM/`fetch failed` → `sandboxai allow`, restart), exit codes, README link; notes that saved allowances add to flags and `--policy` can widen.
- `-h`/`--help` on run, doctor, allow, strict prints the full help to stdout, exit 0 (was Go's flag dump, exit 2); bad flag → `see: sandboxai help`, exit 2. Test `TestSubcommandHelp`.
- Sandbox note ends with a pointer to `sandboxai help` (works inside; allowances only change on the host).
- Docs: "sandbox note" defined in one place (README section "The sandbox note": why, contents, who gets it, `--dry-run` to see it); ADR 0011, status, CLAUDE.md, gaps F23 aligned.
- README known limits: Docker / Gradle / localhost line split into three, each with its fix (local ports; Docker on the host; Gradle `--no-daemon` + `GRADLE_USER_HOME`, untested); gaps F7 updated.
- README known limits: Usability is now an issue / possible solution table (restart after allow-list changes split out as its own row).
- `ps` (F21): README row says it's intentional (host command lines can hold secrets; only own processes visible; setuid `/bin/ps`); cause checked in srt's profile (`process-info* (target same-sandbox)`).
- Checked: `sandboxai help` works inside the sandbox (binary on PATH is readable); `allow list` there fails with EPERM (config hidden, by design).

## 2026-11-15 — README: srt gaps in "What you get"
- "What you get" table now has a "srt alone" column per feature (from `research/srt-wrapper-gap-analysis.md` W1–W13 + strict mode); new rows "Easy, trusted grants", "Presets and proof".

## 2026-11-15 — v0.1.0-alpha.3 (local ports)
- `make release`: check, 36/36 escape tests, README bump, atomic push of `main` + tag. Release commit now conventional (`chore(release): vX`); commits follow Conventional Commits from here on.
- CI and release workflow green; pre-release with both tarballs + `checksums.txt`.
- Verified: checksums OK, arm64 binary reports `0.1.0-alpha.3`, packed README names alpha.3.

## 2026-11-15 — local ports (F27)
- User report: Claude in the sandbox could not start a Go dev server (`bind: operation not permitted`) and had no allowance to point to.
- New opt-in `sandboxai allow [rm] local-ports` / `--allow-local-ports` → srt `allowLocalBinding` (macOS: bind/accept on any local port, connect to localhost on any port). Default off; run banner says when it is on.
- Sandbox note: blocked → how to allow it; allowed → agent may listen.
- Strict mode turns local ports off even when allowed (`Policy.LocalPorts`; srt backend and sandbox note use it), ADR 0012 updated.
- Escape tests +2 (30/30): listening on a local port blocked, host service on localhost unreachable; both probes checked to succeed with `--allow-local-ports` and fail again with `--strict`.
- Verified: bind EPERM by default; with the flag 200 inside and host → sandbox; example.com still blocked.
- Review follow-up: listen escape test uses a free port (a fixed port in use made it pass without srt); ADR 0013; G18 for the all-or-nothing srt rule (F27 closed); research W13; README, SECURITY updated.
- Second review: port probes pass only on EPERM ("Operation not permitted"), not on any failure (missing nc, wrong flags); +4 escape tests (34/34): with local ports allowed both probes work, with strict mode both fail again. `doctor` warns on a saved `local-ports`. Note: only the agent's own HTTP(S)_PROXY on localhost works; strict wording says `sandboxai strict off`. Run banner: a server on 0.0.0.0 is reachable from the network.
- Code review follow-up: strict note no longer asks to allow local ports when they already are (`Grants.AllowLocalPorts`); one precedence rule `policy.LocalPortsOn` for run, doctor and note; listen probe polls with a connect (up to 5s) instead of `sleep 1` + `kill -0`, and moves to a second free port if the first was taken. 34/34 escape tests.
- `/code-review` follow-up (findings 1, 2, 4, 6):
  - G19 (closed): the proxy had no authentication; with local ports allowed, one run's agent could use another run's proxy (allow list, key routes). Per-run token in srt's `parentProxy` URL, 407 without it; dry run prints `<per-run token>`. ADR 0005/0013, SECURITY.
  - Listen probe: a connect that another process answered counted as listening; now it also needs our `nc -l` to have reported no error (it exits silently after one connection), else "in use" → next port. Checked with a foreign listener on the port.
  - `allow local-ports` with saved strict mode on says it has no effect until `sandboxai strict off`.
  - +2 escape tests (36/36): another run's proxy refuses the key route and its allow list. gaps F27 count fixed.
  - Open from the same review, now in gaps: G20 (IPv6/`0.0.0.0` probes), P6 (Linux meaning of `allowLocalBinding`), F28 and F29 (cleanups).

## 2026-11-15 — v0.1.0-alpha.2 via `make release`
- First release through `make release`: check, 28/28 escape tests, README bump (7 lines, alpha.1 → alpha.2), atomic push of `main` + tag.
- Release workflow green: README check passed, provenance skipped (private), pre-release with both tarballs + `checksums.txt`.
- Verified: checksums OK, README install steps with a simulated browser quarantine work, binary reports `0.1.0-alpha.2`, packed README names alpha.2.

## 2026-11-15 — first pre-release
- `.github/workflows/release.yml`: on tag `v*`, `ubuntu-latest` only (macOS minutes 10x): `make check`, cross-compile darwin arm64/amd64 (`CGO_ENABLED=0`, `VERSION` from the tag), tarballs with binary + LICENSE + README, `checksums.txt`, `gh release create --generate-notes` (`--prerelease` when the tag has `-`).
- Escape tests not in the workflow: run `doctor --test` on a Mac before tagging. Verified 28/28 with the cross-built arm64 binary.
- README Quick Start installs from the release: browser download from the Releases page, `tar`, `xattr -c` (macOS tar carries the quarantine flag to the binary; checked), move to `/usr/local/bin`. No `gh` needed (that is for agents/maintainers).
- README pins the latest release (badge + install file names; shields.io can't read a private repo). `make release RELEASE=X.Y.Z[-alpha.N]` bumps it: clean `main` required, `make check`, `doctor --test` on the release build, README `s/<previous tag>/<new>/g`, commit, tag, push.
- Sync: the workflow takes the version from the tag (binary `version`, asset names), and its first step fails if README.md does not name the tag (`releases/tag/vX)` and the arm64 file name), so a tag pushed without `make release` publishes nothing.
- Best-practice check: tag-driven SemVer releases, auto pre-release, checksums are standard; a version pinned in the README is the release-please style, needed while private + pre-release only. Switch to version-free `latest` links later (gaps P5).
- CI `check` job fails once the repo is public while the README still pins the release (gaps P5), so the switch can't be forgotten.
- Provenance: `actions/attest@v4` (SLSA build provenance for the tarballs). Skipped while the repo is private (needs GitHub Enterprise Cloud there); starts on its own once public.
- Tag `v0.1.0-alpha.1`. Binaries unsigned (browser downloads need `xattr -c`).

## 2026-11-14 — CI
- `.github/workflows/ci.yml`: `make check` (staticcheck 2025.1.1, Go from `go.mod`) on `ubuntu-latest` for every push to `main` and every PR; escape tests on `macos-latest` only on manual runs (`gh workflow run ci`), because macOS minutes count 10x on a private repo. srt pinned in the workflow too (keep in step with `backend.SrtVersion`).
- First macOS run: `make check` passed, escape tests 27/28. "allowed domain works" failed with curl exit 60. Three diagnostic runs (throwaway branch, deleted): tunnel through srt and our proxy works; `/etc/ssl/cert.pem` readable inside; outside curl verifies, inside fails even with `--cacert`. The runner image replaced `cert.pem`; macOS curl outside falls back to Keychain trust, which is blocked inside (gap F26). The test now uses `curl -k` (it checks reachability through the allow list, not TLS trust).

## 2026-11-14 — Git repo
- `git init` (branch `main`), initial commit, pushed to https://github.com/rainan16/sandboxai (private). `bin/` and `misc/` stay out (`.gitignore`); secret scan before the commit found only fake test tokens.

## 2026-11-14 — Strict mode: block the model API's server-side web tools
- User report: sandboxed Claude read data from sites that were not allowed ("research latest zero day vectors"). Reproduced with `-v`: only `route anthropic POST /v1/messages`; WebSearch returned iana.org results (runs on Anthropic's servers), local WebFetch of example.org was blocked. Not an escape, but the allow list does not cover server-side tools (G17).
- New **strict mode**, off by default (ADR 0012): `sandboxai strict on|off`, `--strict`, policy `strict`. The proxy refuses model API POSTs that use web search, web fetch or the MCP connector (403 `permission_error` + `X-Proxy-Error`); `sandboxai allow web-search` / `--allow-web-search` re-enables search. Body check fails closed (duplicate keys, malformed tools, trailing data, compressed body); MCP routes not inspected. Sandbox note says strict mode is on; `doctor`, `allow list` and run start show it.
- Verified: unit tests (body check incl. parser differentials, strict route never calls upstream, strict off unchanged, MCP route, gzip, config/flag round trip, note); real `run --strict claude -p`: WebSearch refused with reason and fix, regular requests fine; with `--allow-web-search` search works. `make check` passes.
- Docs: ADR 0012 (new), 0007 (route bodies readable without interception; stale `/r/NAME` URL fixed), 0009 (`strict`, `allow_web_search` fields), 0011 (note under strict); README (feature table, commands, flags, Strict mode section, known limit, roadmap), SECURITY scope, CLAUDE.md, gaps G17, status next steps (check codex/opencode server tools).
- Real config left unchanged: strict stays off until the user runs `sandboxai strict on` (default off by user decision).

## 2026-11-14 — Repo review: validation, signals, cleanups
- **Workdir too broad (security):** the workdir is writable and was never checked, so `cd ~ && sandboxai run` made all of home writable (incl. `~/.zshrc`, run by the host shell) and `cd /` the whole disk (dry-run showed `allowWrite: ["/"]`). Now refused: workdir and granted paths must not be `/`, `$HOME` or a parent of it (`/Users`); `ValidatePath` gained the parent check.
- **One validation for every source:** `Policy.Validate` checks workdir, `read_only`/`read_write`, `allow_domains` and `env` for flags, saved config and `--policy` files alike (`cmdRun` validates the merged policy once). A policy file can no longer drop `hide_read` (merged like `deny`).
- **Secret env names refused (hard requirement 3):** `policy.ValidateEnv` rejects names with a word like `TOKEN`, `KEY`, `SECRET`, `PASSWORD`, `AUTH`, `PAT` (split at `_`, so `TOKENIZER_MODE` passes) for `--env`, `allow env`, config and policy files (`env` and `set_env` keys). Hard block by decision, no override flag: a secret belongs on a proxy route (`--secret`), not in the env. `sandboxai allow` reads the config unvalidated (`policy.ReadConfig`) so such an entry can still be listed and removed; `run` and `doctor` report it with the `allow rm` fix.
- **Signals:** Ctrl-C was turned into SIGKILL for srt (`exec.CommandContext` default). Now Ctrl-C reaches the sandboxed command from the terminal and sandboxai only swallows it once the command runs; SIGTERM/SIGHUP cancel the run, srt gets SIGTERM and 5 s before a kill, temp dirs are removed. Verified through a pty (sandboxed `sh` traps Ctrl-C and keeps running) and with `kill -TERM` (no `/tmp/sandboxai-run-*` left).
- **Dry run reads no secret:** `session.Start` takes the header function; `--dry-run` passes `session.NoHeaders` (no Keychain read).
- Cleanups: `absPath("~")` expands; one `platform.VersionLess` replaces `versionLess` + `versionAtLeast`; `platform.Info.HasSandboxExec` dropped (srt preflight looks it up); proxy reuses one transport for plain HTTP.
- Docs: ADR 0003 and 0006 superseded by 0010, 0005, 0008 and 0009 amended (0005: secret env names refused, route URL now the fake `*.sandboxai.internal` host), 0010 no longer mentions `--isolation`/microvm; README (path and env rules, Ctrl-C/SIGTERM, microvm deferred), SECURITY scope, CLAUDE.md; G1 and G15 rows shortened (history below).
- Verified: new unit tests (broad workdir, policy file checks, env names, unvalidated read + `allow rm`, cancel → SIGTERM, dry run without secret, `VersionLess`); `make check`; 28/28 escape tests; real dry-runs from `~`, `/`, `/Users` refused.
- Gap history moved out of `gaps.md`:
  - G1 before the fix: reads were deny-list only. Demonstrated 2026-11-14 from inside: `/etc/passwd`, `~/.zshrc`, `~/.claude/settings.json` readable; plaintext-secret dotfiles not on the deny list (`~/.netrc`, `~/.git-credentials`, `~/.config/gh/hosts.yml`, `~/.docker/config.json`, `~/.kube/config`, `~/.npmrc`, `export KEY=` in rc files) leaked without a shell. Escape tests then only checked rc files were not writable.
  - G15 before the fix: `~/.claude.json` was writable inside (F13/F18 kept it `read_write` plus a tmp glob for atomic saves). The host Claude Code reads it (`mcpServers`, project trust), so the agent could plant an MCP server that runs unsandboxed on the next host start; confirmed writable from inside (append and tmp+rename). Re-checked after the fix from inside `run claude`: append, tmp+rename, lock dir, hard link and symlink writes to the host file all `EPERM`; `.config.json` cannot be created, symlinked or renamed in; real `run claude -p` leaves the host file byte-identical.

## 2026-11-14 — Folder allow list on par with hosts
- `policy.SandboxNote` now takes `Grants` and lists writable folders (workdir + granted) and extra read-only folders, says a denied path is a deliberate `EPERM`, and points to `sandboxai allow read|write PATH` / `--allow-read|--allow-write`. Folders are captured before the preset's Setup, so its config dirs (`~/.claude`, shell dir) are not listed.
- `policy.ValidatePath`: absolute, not `/`, not `$HOME` itself (would undo G1). Used for the saved config, `sandboxai allow read|write`, and the run flags.
- Verified: unit tests (note contents, preset dirs excluded, path validation); `allow read $HOME` and `allow read /` rejected, subfolder saved (scratch HOME); dry-run note shows the folders; `make check` passes.
- Real `run claude -p` (canary folder under `$HOME`): not granted → Claude calls it a sandbox block and suggests `sandboxai allow read PATH`; with `--allow-read` the note lists the folder, the read works, and a write fails with `EPERM`, which Claude reports along with `sandboxai allow write PATH`. Finding F25: Claude Code's own permission check asks about granted folders outside the workdir unless `--add-dir` is passed. Won't fix: Claude permissions and the sandbox stay separate (user decision).

## 2026-11-14 — G16: remote MCP servers with headers via proxy route
- Remote (`http`/`sse`, https) MCP servers with `headers` are synced into the sandbox config rewritten to `http://mcp-<hash>.sandboxai.internal/<path>` without headers; the claude preset registers one route per server (`Source: claude-mcp`, scope + name only, no values in the policy).
- Proxy: credential function now returns a header set (`session.HostHeaders`); MCP routes read the headers from the host `~/.claude.json` per request, `${VAR}` / `${VAR:-default}` expanded from the host env; agent-sent values are replaced. `RouteDomain` moved to `policy`. Routes without `BaseURLEnv` add no env vars.
- Verified: unit tests (rewrite, stable per-scope route names, non-routable cases, env expansion, missing var, multi-header injection); end to end with a temp HOME against httpbin.org: upstream got `Bearer <host token>`, agent's header replaced, token not in sandbox env/config; real `claude mcp list` POSTs through the route. Real `run claude -p` and 28/28 escape tests still pass.
- Open (G16): stdio servers with `env`; tokens in `args`/URL; not tried with a real authenticated MCP server.

## 2026-11-14 — G15 follow-up: MCP server sync
- Problems: the first-run copy took MCP servers as they were, so a server with `env`/`headers` (tokens) would reach the agent (hard requirement 3); host changes after the first run never reached the sandbox.
- Fix (`internal/policy/claude_config.go`, moved out of `agents.go`): first-run copy strips MCP servers; every run syncs user + project-local servers host → sandbox. Host wins on a name clash, servers added inside are kept, servers removed on the host are removed inside (placed names in hidden `~/.local/state/sandboxai/claude-mcp.json`). Servers with `env`/`headers` stay on the host with a stderr note (G16). Old seeds are migrated: entries identical to the host's count as placed.
- Bug caught on the real run: the state file was only written when the config changed → fixed, regression test added.
- Verified: unit tests (seed, add/remove/update, new project scope, clash, inside-added kept, secrets filtered, migration, removal after no-op first sync); real run: project server kept, state recorded, host file byte-identical; 28/28 escape tests, `make check` pass.

## 2026-11-14 — G15 follow-up: refresh host-owned keys
- Problem: the sandbox copy of the global config froze at seed time; inside, nonessential traffic is off, so feature flags, model lists and the account name went stale.
- Fix: `syncClaudeConfig` copies `oauthAccount` and every `cached*` / `*Cache` key host → sandbox each run (only when changed, under `~/.claude/.claude.json.lock`, skipped if a sandboxed session holds it). MCP servers, project trust, allowed tools stay separate.
- Verified: unit test (seed, selective refresh, lock skip); real run with two stale cache keys → both match the host afterwards, sandbox-only state kept, host file byte-identical; 28/28 escape tests, `make check` pass.

## 2026-11-14 — G15 closed: sandboxed Claude gets its own global config
- Risk: `~/.claude.json` was writable inside (F13/F18). The host Claude Code reads it (`mcpServers`, per-project trust), so the agent could plant an MCP server that runs unsandboxed on the next host start. Second vector found: host Claude Code uses `~/.claude/.config.json` (legacy) as its global config when present, and `~/.claude` is writable.
- Claude Code 2.1.311: global config = `join(CLAUDE_CONFIG_DIR || homedir, ".claude.json")`, user settings = `join(CLAUDE_CONFIG_DIR || ~/.claude, "settings.json")`. So `CLAUDE_CONFIG_DIR=~/.claude` moves only the global config.
- Fix: claude preset sets `CLAUDE_CONFIG_DIR=~/.claude`; seeds `~/.claude/.claude.json` from the host file once; drops `~/.claude.json` (+ tmp glob, lock) from `read_write`, so it is hidden again (account info no longer readable inside); deny-write `~/.claude/.config.json`. No sync back.
- Escape tests 24 → 28 (claude preset against a fake home, so a failing probe cannot touch the real file) + host-side check that the fake host config is unchanged. `make check` passes; a unit test that seeded the real home now uses a temp `HOME`.
- Verified: `run claude -p` answers; host `~/.claude.json` byte-identical; `~/.claude/.claude.json` updated.

## 2026-11-14 — F18 fixed: ~/.claude.json lock under srt
- Cause: Claude Code locks `~/.claude.json` by creating the dir `~/.claude.json.lock` before saving; under hidden `$HOME` that `mkdir` failed (`EPERM`), so every save ran unlocked (lost updates with concurrent sessions).
- Fix: claude preset adds `~/.claude.json.lock` to `read_write` (same pattern as F13). Plugins marketplace lock stays denied (plugins are host-only).
- Verified with a stand-in `claude` script under srt: lock dir create/remove works; `~/.claude.json.lockX` and the plugins lock are denied. `make check` passes.

## 2026-11-14 — Escape self-test from inside + settings-secret warning (G13, G14)
- Probed the sandbox from inside a `run claude` session. Holds: secret reads denied (`~/.ssh`, `.credentials.json`, `~/.aws`, `~/.zshrc`); real API key absent (proxy-injected); every write-to-exec vector denied (project `.claude/*` — `mkdir .claude` itself fails — `.mcp.json`, `.git/config`, `.git/hooks`, global settings/hooks/plugins/skills/commands, `statusline-command.sh`, `~/.zshrc`, `/etc/hosts`); network egress blocked (unapproved domains + direct-IP, G5 working).
- G13: `~/.claude/settings.json` is readable inside — it is config Claude Code needs (not a secret store), so we accept it (ADR 0005) rather than hide it. `doctor` now warns if settings has an `env` block or `apiKeyHelper` (both exposed to the sandboxed agent). Verified: silent on a clean file, fires on a planted one. `go build`/`vet` pass (via writable GOCACHE; host cache is denied inside).
- G14: `~/.claude/shell-snapshots/` is writable (host sources snapshots) — logged as a gap; fix is to redirect the sandboxed agent's snapshots to a private per-run dir, not a blanket deny-write (the in-sandbox Bash tool writes there too). Tampered one snapshot to confirm, then reverted it.

## 2026-11-14 — Hardening review (G2, G5, G10)
- Code review of srt settings, policy and proxy from inside a sandboxed Claude session; checked srt 0.0.83's built-in write denies (`DANGEROUS_FILES`, `getDangerousDirectories`).
- G2: srt protects `.git/hooks`, `.git/config`, `.mcp.json`, `.vscode`, `.idea`, `.claude/commands`, `.claude/agents`, but not project `.claude/settings*.json`, `.claude/hooks`, `.claude/skills`. A planted hook would run unsandboxed on the next host `claude` start. Fix: default `deny_write` for these (plus srt's Claude ones and `.mcp.json`).
- G5: proxy blocks private ranges (RFC1918, CGNAT, ULA, multicast). Resolves the open question "block private ranges by default" → block.
- G10 (partial): policy file merges into the built-in deny lists instead of replacing them.
- Escape tests: +6 probes (.git/config, project Claude settings/hooks, .mcp.json, rename-parent swap) and a host-side check that the settings file is unchanged. Verified on the host 2026-11-14: 24/24 pass.
- Unit tests for the policy and proxy changes pass; socket tests need the host.

## 2026-11-14 — G1 fixed: home hidden from reads
- Security issue: reads were a deny list; from inside the sandbox `~/.zshrc`, `~/.claude/settings.json` and any unlisted plaintext-secret dotfile were readable.
- Fix: new policy field `hide_read` (default: `$HOME`) → srt `denyRead`; `allowRead` = workdir + `read_only` + `read_write`. Credential denies still win inside re-opened paths.
- Escape tests: canary dotfile in `~` and `~/.zshrc` must be unreadable (16/16 pass). `run claude -p` still works. `make check` passes.
- Trade-off: tools that read `~/.gitconfig` etc. need `--allow-read`.

## 2026-11-14 — internal/ is srt-only
- Removed: bwrap, wintoken, microvm backends; `__bridge` (Linux socket bridge); Linux/Windows platform probes (WSL, KVM, Landlock, WHP); proxy `/r/NAME` path routes; Transport/Isolation types; `--isolation` and `--backend` flags.
- `session.Start` no longer takes a backend: our proxy is always srt's parentProxy on a loopback port.
- Backup of the old `internal/` and `cmd/`: `misc/removed-non-srt/internal-cmd-before-srt-only.tgz`.
- Policy `network.mode` removed (was never enforced; network = `allow_domains` + routes). `Finalize` removed.
- `run` prints the applied agent preset to stderr (`sandboxai: agent preset claude`).
- Proxy dial: tries every resolved IP in order (was: first only, broke on IPv6 without a route); refuses the host if any resolved IP is internal.
- `make check` passes, `doctor --test` 14/14.

## 2026-11-14 — Claude TUI leaves last frame after exit
- Cause 1: fullscreen renderer is a rollout flag on the host; inside it reads as off (nonessential traffic disabled) → classic renderer. Fix: `"tui": "fullscreen"` in host settings; claude preset passes `CLAUDE_CODE_NO_FLICKER` through.
- Verified under a pty: `/exit` output byte-identical to host; prompt + Ctrl-C ×2 leaves the alt screen and prints the resume line.
- Remaining: inside herdr the frame still stays (plain terminal clean) → known limit, gaps F14.

## 2026-11-14 — Claude state saves fixed under srt (F13)
- Symptom: the fullscreen question came back on every `sandboxai run claude`.
- Cause: Claude Code saves `~/.claude.json` by writing `~/.claude.json.tmp.<random>` and renaming it over the original. Only the target was writable, so every save failed with EPERM, silently.
- Fix: claude preset adds `~/.claude.json.tmp.*` to `ReadWrite`. srt compiles it to a Seatbelt regex; verified: atomic save works, other new files in `~` still denied. bwrap skips glob write entries (it cannot bind files that do not exist yet).

## 2026-11-14 — Cleanup: docs follow srt, seatbelt removed
- ADR 0010 (srt as engine, unbundled for now); 0002 amended, 0003 partly superseded.
- `gaps.md` is now the single gap list (old G/P + W items merged, closed ones dropped). srt analysis moved to `docs/research/`.
- Removed the untested `seatbelt` backend (srt builds the Seatbelt profile).
- `backend.Transport` type (`TransportUnix`, `TransportTCP`, `TransportParent`) replaces bare strings.
- Tests: `internal/session` (no real key in sandbox env for every transport, no proxy without network, host secret, Claude OAuth token parsing, expiry and cache), `cmd/sandboxai` (flags, run fails closed on bad input).
- `SECURITY.md` added.
- Routes are unique by name (`Policy.SetRoute`): `--secret anthropic` + `run claude` used to add the route twice and failed without `ANTHROPIC_API_KEY`; the preset route now wins.
- README rewritten: srt as engine, install steps, full deny lists, known limits, links to docs and SECURITY.md.
- Research merged: `misc/docs` landscape + platform fit → `docs/research/landscape-2026-11.md`; ideas backlog folded into `gaps.md` (new Source column, F8–F12); `architecture-v0.md` dropped (superseded by ADRs). `misc/` now holds only private notes.

## 2026-11-14 — `srt` backend on Mac (W1, W2, W3, W4, W7, W11)
- New `internal/backend/srt.go`: default OS backend on macOS. No fallback to `seatbelt` if srt is not ready.
- **W7 preflight** (`Check`): srt == 0.0.83 (pinned), Node ≥ 22.12, ripgrep, sandbox-exec; otherwise refuse to run.
- **W4 settings**: policy + flags → srt JSON in a 0600 temp dir outside the workdir; that dir is also in denyRead/denyWrite. `--dry-run` prints it.
- **W1 env**: srt is started with the scrubbed env (PATH, HOME, LANG, TERM, USER, SHELL, TMPDIR + `--env`). srt then adds its own proxy vars.
- **W3 deny list**: `policy.Default` now covers ~/.ssh, .gnupg, .aws, .kube, .azure, gcloud, gh, docker config, .npmrc, .netrc, .git-credentials, .pypirc, shell histories, Keychains, Cookies, browser profiles, `**/.env`, `**/.env.*`, `**/.envrc`.
- **W2 key route, parentProxy shape verified**: `network.parentProxy {http, https}` = our proxy on loopback. srt never chains loopback targets through a parent proxy and the sandbox cannot reach loopback itself, so `/r/NAME` on 127.0.0.1 does not work. Fix: fake route host `http://NAME.sandboxai.internal` (added to srt allowedDomains) → srt proxy → our proxy → real HTTPS upstream with the host-side key. No TLS interception (ADR 0007 kept).
- **W11** `sandboxai doctor --test`: 13 escape tests, all pass on this Mac (workdir write, outside write, ~/.ssh, .env, .git/hooks, ~/.zshrc, env leak, API key, allowed/unknown domain, direct egress, metadata IP, key route → 401 with fake key).
- Unit tests added: srt settings, env scrub, version check, route host.

## 2026-11-14 — `sandboxai run claude` preset (W5), incl. subscription login
- Decisions (user): support OAuth/subscription login; `~/.claude` writable except settings, hooks, skills, plugins.
- `internal/policy/agents.go`: `sandboxai run [flags] claude [args]` adds the preset (matched on the command's base name).
- **Login without the token in the sandbox**: Claude Code keeps the subscription login in the macOS Keychain item `Claude Code-credentials` (JSON, `claudeAiOauth.accessToken`). Our proxy reads it on the host per request (30 s cache) and sets `Authorization: Bearer …` + `anthropic-beta: oauth-2025-04-20`. Inside: `ANTHROPIC_BASE_URL=http://anthropic.sandboxai.internal`, `ANTHROPIC_AUTH_TOKEN=<placeholder>`. If the host has `ANTHROPIC_API_KEY`, the API-key route is used instead.
- Keychain is not readable from the sandbox (`security find-generic-password` fails with ~/Library/Keychains on the deny list) — now escape test 14.
- Files: `~/.claude` + `~/.claude.json` writable; read-only: settings.json, settings.local.json, hooks, skills, plugins, commands, agents, CLAUDE.md, keybindings.json, statusline script; `~/.claude/.credentials.json` unreadable.
- Env: `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_AUTOUPDATER=1` (no other hosts needed).
- New policy fields: `deny_write`, `set_env`, route `source` / `add_header` / `add_value`. Proxy asks for the credential per request.
- Verified: `sandboxai run claude -p "…"` answers with the Pro subscription (one `/v1/messages` through the route). Preset rules checked with a stand-in script: home/settings/hooks writes blocked, ~/.claude write OK, Keychain blocked, github.com denied.
- **Fix: cursor keys printed `^[[A` in the TUI.** srt's Seatbelt profile denies ioctl on `/dev/ttys*` by default, so Claude Code could not switch the terminal to raw mode. Now `allowPty: true` in the generated settings. Checked under a pty: raw mode works; keystroke injection into the terminal (TIOCSTI) is still refused (EPERM). Side effect: the agent may open ptys and write to the user's other terminal windows (output only).
- Limits / open:
  - Interactive TUI: user confirmed it starts and cursor keys work after the allowPty fix. Longer real-work session not done yet.
  - Token refresh: we do not refresh (refresh token rotates, belongs to Claude Code). Expired login → error "run `claude` once outside the sandbox". Tokens last ~8 h.
  - "Model claude-fable-5-2 isn't recognized": **not a sandbox issue** — same warning on the host. `~/.claude/settings.json` sets that model and Claude Code 2.1.311 (Homebrew) does not know it. Still answers (assumes 200k window). Fix on the user side: `brew upgrade --cask claude-code` or pick another model.
  - `~/.claude.json` holds account info (email, org), readable by the agent. MCP servers, WebFetch/WebSearch need extra `--allow-net`.

## 2026-11-14 — Plain srt on Mac (no sandboxai yet)
- Installed srt **0.0.83** (pinned, `npm i -g @anthropic-ai/sandbox-runtime@0.0.83`), ripgrep 15.2.0 (brew). Node 24.10, Go 1.26.4.
- Settings: allowedDomains [example.com], denyRead [~/.ssh, **/.env], allowWrite [.].
- Blocked as expected: write outside workdir, read ~/.ssh, read .env, write .git/hooks and ~/.zshrc (built-in mandatory denies), github.com (proxy 403), direct egress bypassing proxy (no DNS), 169.254.169.254.
- Allowed: workdir write, https://example.com (200).
- **Leak: whole host env inherited (W1 confirmed).** Fix in wrapper with an env allow list.
- Mechanics seen: generated Seatbelt profile (`deny default`) via sandbox-exec; one mux proxy (HTTP+SOCKS) on a random localhost port with per-run basic-auth creds in HTTP_PROXY; SSH tunnelled via `SRT_SSH_PROXY_COMMAND`; no ~/.srt-settings.json by default (sandboxai must always pass `-s`).

## 2026-11-14 — Moved to local Mac development
- Repo rebuilt from the claude.ai project copy (commit 44deeb0 content) plus all design/research docs under `docs/`, for work with Claude Code on the user's Mac.
- Goal: srt-wrapper Mac milestone (see `docs/research/srt-wrapper-gap-analysis.md`).

## 2026-11-10 — Research + v0 CLI

### Research
- Surveyed ~55 agent sandboxes (local wrappers, containers, microVMs, cloud). Sheet: https://claude.ai/artifact/Vz86YPF82LDpa1WvRN3FLj
- Requirements fixed: open source; Windows native + WSL2 + Linux + macOS; agent never sees env/API tokens; easy file and network grants.
- Only Anthropic srt covers all four platforms standalone (Windows alpha). Chosen direction: one Go CLI, two backends per platform (ADRs 0001–0009).

### Built (commit 44deeb0, ~1.35k lines Go, stdlib only)
- `sandboxai run | doctor | version`, internal `__bridge`.
- Platform detection: OS, WSL1/WSL2, /dev/kvm, bwrap, Landlock ABI (syscall), sandbox-exec, WHP.
- Backends: `bwrap` (Linux/WSL2, working), `seatbelt` (macOS, compiles, untested), `wintoken` and `microvm` (stubs with design notes).
- Egress proxy: allow-listed CONNECT, absolute-URL HTTP forwarding, `/r/NAME` routes with host-side key injection (presets anthropic, openai), internal IPs blocked.
- Flags: --allow-read, --allow-write, --allow-net, --secret, --env, --isolation, --backend, --policy, --dry-run, -v.
- Cross-compiles: linux/amd64, darwin/amd64+arm64, windows/amd64 (~3.5 MB).

### Verified (Linux, bubblewrap)
- Workdir read/write OK; writes outside fail (read-only FS); ~/.ssh hidden; project .env "Permission denied".
- Env: only PATH, HOME, TERM (+ proxy vars); AWS secret stripped; ANTHROPIC_API_KEY = placeholder; real key in no env var.
- Network: non-allowed host → proxy DENY with hint; direct connection bypassing proxy → no route; route reached api.anthropic.com (401 with fake key = path works).
- Unit tests: key injection (placeholder replaced by real key), allow-list matching, blocked IPs — passing.

## 2026-11-14 — project cleanup
- `misc/` (gitignored): research notes, old architecture-v0, ideas backlog. `bin/` (gitignored): build output.
- Makefile (`check`, `build`); doc comments on exported names; `slices` instead of `sort`; planned backends return `ErrNotImplemented` everywhere; README updated to srt.
- Module path → `github.com/rainan16/sandboxai`; Apache-2.0 LICENSE; staticcheck in `make check` (ST1005 fixes); status moved from CLAUDE.md to `docs/progress/status.md`.

## 2026-11-14 — bash/zsh work inside the sandbox
- Problem: srt sets `TMPDIR=/tmp/claude` but never creates it; shells also hit hidden `~/.zshrc`/`~/.bashrc` and unwritable history.
- srt backend: per-run temp dir with `settings/` (hidden) and `tmp/` (writable), `CLAUDE_CODE_TMPDIR` → srt's `TMPDIR`, `TMPPREFIX` for zsh here-docs. Fixes F15 (verified: Bash tool works inside `run claude`, scratch dir lands in the run temp dir).
- Presets `bash`, `zsh`: `ZDOTDIR` / `--rcfile` + `HISTFILE` → `~/.local/state/sandboxai/shell/`; rc files deny-write. Presets may now adjust argv.
- Verified: interactive zsh and bash start clean, here-docs, `$TMPDIR`, history saved, rc not writable, `~/.zshrc` unreadable; `make check` and 16/16 escape tests pass.
- Verified from inside `run claude`: Bash tool works (F15 fixed); `TMPDIR` and `CLAUDE_CODE_TMPDIR` point to the per-run temp dir.

## 2026-11-14 — F17: per-run XDG_RUNTIME_DIR
- srt backend: `/tmp/sandboxai-run-*` (0700, removed on exit) as `XDG_RUNTIME_DIR`, writable, and the only dir in srt `allowUnixSockets`.
- Verified: Claude Code's messaging socket lands at `<run dir>/cc-socks/<pid>.sock`; two processes in one run talk over it; bind elsewhere (workdir, TMPDIR, /tmp) and connect to a host socket → `EPERM`.
- Escape tests 16 → 18: host Unix socket unreachable; socket in run dir works.


## 2026-11-14 — G15 re-checked from inside `run claude`
- `CLAUDE_CONFIG_DIR=~/.claude`. Host `~/.claude.json`: read, append, tmp+rename, lock mkdir, hard link, write through symlink → all `EPERM`.
- `~/.claude/.config.json`: create, symlink, rename-into-place → `EPERM`; `~/.claude` rename → `EPERM`.
- Own `~/.claude/.claude.json` writable; `oauthAccount` + `cached*`/`*Cache` keys present; `mcpServers` empty (none on host to sync). `~/.local/state/sandboxai/claude-mcp.json` hidden.

## 2026-11-14 — README for alpha
- Intro scoped to macOS alpha (was: all four platforms).
- Known limits extended: any port on allowed hosts (G5), pty (G9), shell-snapshots (G14), system dirs readable (G1), `--policy` can widen (G10), MCP env/args (G16), symlinked skills (F19), `ps` (F21), Docker/localhost (F7), install (P4).

## 2026-11-14 — claude is the default agent
- `sandboxai run [flags]` without a command runs `claude`. Bare `sandboxai` still prints usage.

## 2026-11-14 — doctor output
- `doctor` prints a checklist: version + platform, each requirement (ok/FAIL with found version and fix), claude version, auth mode (API key vs login), settings warnings, then `ready`/`not ready` with next steps.
- `backend.Requirements` lists per-dependency results; `srt.Check` is built from it.
- Claude version check: `policy.ClaudeTestedVersion` (2.1.311); older Claude Code → `warn` in doctor, never blocks. Bump it when a newer Claude passes escape tests + interactive run.

## 2026-11-14 — flag order
- `run claude --dry-run` passed `--dry-run` to Claude (flags parse only before the command). Kept the order (`-v` would clash with agent flags); help and README now say flags go before the command.

## 2026-11-14 — saved allowances (`sandboxai allow`)
- User asked for a pushable allow config, e.g. `*gitlab.*`. That pattern is not possible: srt only accepts `example.com` / `*.example.com`, and it would match `gitlab.attacker.com`. Use `gitlab.com`, `*.gitlab.com`, own hosts.
- `~/.config/sandboxai/config.json` (0600), auto-loaded by `run`, adds like the flags. `sandboxai allow` adds/removes/lists; read/write paths stored absolute. `run` prints how many entries were loaded; `doctor` shows the count and fails on an invalid file.
- `policy.ValidateDomain` now checks `--allow-net` too (fails before srt does, with a hint).
- Verified: saved `gitlab.com` + `*.gitlab.com` → gitlab.com 301, about.gitlab.com 200, github.com blocked. Escape tests ignore the user config (built from `policy.Default`).

## 2026-11-14 — blocked hosts read as deliberate
- srt already answers 403 `host is not on the allow list` (`X-Proxy-Error: blocked-by-allowlist`), but Node fetch turns a failed CONNECT into a generic error, so Claude could not tell policy from outage.
- claude preset: `--append-system-prompt` with the allowed hosts, how a block looks, "don't retry or work around", and the `sandboxai allow net HOST` fix. Merged into a user's own `--append-system-prompt`; skipped for subcommands (`mcp`, `doctor`, …, list in `claudeSubcommands`).
- Proxy: deny and internal-address refusals are 403 `blocked by sandbox policy (deliberate, not a network error)` + `X-Proxy-Error: blocked-by-sandboxai-policy`.
- Verified: `run claude -p "Read https://github.com/…"` with gitlab-only allow list → Claude names github.com as blocked by the sandbox policy, does not retry, suggests `sandboxai allow net github.com`.
- Generic: there is no agent-neutral channel. Node `fetch` reports a blocked host as `fetch failed` / `ENOTFOUND` (it ignores HTTPS_PROXY); with `NODE_USE_ENV_PROXY=1` as `Request was cancelled.` — the 403 and its reason are lost, and without TLS interception we can't add a page. So: one agent-neutral `policy.SandboxNote`, delivered per preset (`Agent{Setup, Instruct}`); Claude via `--append-system-prompt`, OpenCode later. Re-verified with a real `claude -p` run.
- Rejected: writing `AGENTS.md`/`CLAUDE.md` into the project (changes the repo, leaks into host sessions); Claude's undocumented env vars like `CLAUDE_CODE_APPEND_PROMPT_HEAD` (unstable, still Claude-only); `NODE_USE_ENV_PROXY=1` by default (error is no clearer).
- Known limit (README, status): shells and `-- CMD` get no note; allow-list changes need a restart. `TestApplyAgentInstructs` runs with a temp HOME (presets write to home).
