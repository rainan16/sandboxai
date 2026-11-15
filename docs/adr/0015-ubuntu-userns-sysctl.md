# ADR 0015: Ubuntu 24.04+: srt's documented sysctl, no AppArmor policy of our own

Status: Accepted — 2026-11-15. Supersedes ADR 0014.

## Context
Ubuntu 24.04+ (and most WSL2 installs) set `kernel.apparmor_restrict_unprivileged_userns=1`: a new user namespace gets no capabilities. srt needs them twice: bubblewrap builds the sandbox in one, srt's seccomp helper (`apply-seccomp`) makes a nested one inside it.

ADR 0014 gave bubblewrap and a root-owned copy of the helper their own AppArmor profiles. CI on real hosts (2026-11-15) showed it cannot work:
- bubblewrap sets no_new_privs before it starts anything. AppArmor then allows only transitions to an equal or narrower label (stacking). 24.04 with our policy: `bwrap: execvp true: Operation not permitted` (the switch to our child profile was refused).
- 25.04+ ship Ubuntu's `bwrap-userns-restrict`, which stacks `unpriv_bwrap` (no capabilities) on whatever bwrap starts, for the same reason. Rules in its `local/` hooks sending the helper to our profile: exec refused. `priority=` is not a profile flag (parser 5.0.2).
- So the helper can only get capabilities if whatever bubblewrap starts has them: any program could then use `bwrap` around the restriction, which is the sysctl with extra steps.

## Decision
- `doctor`'s `namespaces` row names srt's documented fix ([srt README](https://github.com/anthropics/sandbox-runtime#platform-specific-dependencies), "Ubuntu 24.04+ note"), permanent: `kernel.apparmor_restrict_unprivileged_userns=0` in `/etc/sysctl.d/99-srt-userns.conf`. It states the cost (machine-wide) and links srt, so users see it is an srt requirement, not a sandboxai setting. sandboxai never changes it.
- Ubuntu 25.04+: Ubuntu's `bwrap-userns-restrict` still stacks `unpriv_bwrap` on whatever bwrap starts with the sysctl off (CI 26.04: helper `setgroups` EPERM after the sysctl). srt's README does not cover it. Once the restriction is off it protects nothing (any program may create user namespaces), so `doctor` adds disabling it the AppArmor way: link in `/etc/apparmor.d/disable/` (survives upgrades) and `apparmor_parser -R`. Never alone: under the restriction bwrap needs that profile. `doctor` prints one command, in backticks after `Run:`; CI runs exactly that.
- `--apparmor-install`, the profiles, the root copy of the helper and its pinned sha256 are removed. Kept: the helper from the pinned srt package is pinned in srt's settings, and a missing helper blocks the run (ADR 0004).
- CI Linux jobs (ubuntu-24.04, ubuntu-26.04) turn the restriction off as srt documents.
- Open issue, not filed upstream for now (gaps P9): a srt mode whose helper needs no nested user namespace with capabilities; then revisit a narrower fix.

## Rejected
- ADR 0014's policy, and Ubuntu's `local/` hooks: blocked by no_new_privs (above).
- A bwrap child profile with capabilities: bwrap becomes a way around the restriction for any program.
- `allowAllUnixSockets` (no helper) or `allowNestedUserNamespaces`: weaken the sandbox itself (ADR 0004).
- Turning the restriction off only while sandboxai runs: root on every run, the machine exposed during each run anyway.

## Consequences
- On Ubuntu 24.04+ the whole machine loses the restriction, as on Debian, Fedora and Arch by default. Inside the sandbox srt's seccomp filter still refuses new user namespaces; the exposure is other programs on the host.
- One command, no reinstall after srt upgrades, no pinned hash to bump.
