# ADR 0014: AppArmor policy for srt on Ubuntu 24.04+, not the machine-wide sysctl

Status: Accepted — 2026-11-15 (not yet run on a real host; CI `escape-linux` (24.04) and `escape-ubuntu-vm` (25.04, 26.04) are the first tests). Reviewed 2026-11-15: kept, with one open conflict on 25.04+ (below).

## Context
Ubuntu 24.04+ (and most WSL2 installs) set `kernel.apparmor_restrict_unprivileged_userns=1`: a new user namespace gets no capabilities. srt needs them twice: bubblewrap builds the sandbox in one, srt's seccomp helper (`apply-seccomp`) makes a nested one. srt's README offers the sysctl (off for every program on the machine) or an AppArmor profile for "the relevant binaries". The restriction blocks a common step in kernel exploits, so turning it off machine-wide trades away a host protection for the sandbox.

## Decision
- `sandboxai doctor --apparmor-install` prints a root script (review, then `| sudo sh`). The `namespaces` preflight row names it first, the sysctl second.
- The script copies srt's helper to a root-owned, versioned path (`/usr/local/libexec/sandboxai/srt-VERSION/apply-seccomp`) after checking a sha256 pinned with `SrtVersion`, on root's own copy. A profile attaches by path, so a user-writable path (nvm, user npm prefix) would let any program of that user take the helper's place.
- Policy: four profiles after Ubuntu's `bwrap-userns-restrict`. bubblewrap and the root copy of the helper may use user namespaces and capabilities; whatever they start runs in a child profile with neither. No profile is unconfined: the helper's `SRT_ALLOW_NESTED_USERNS=1` lifts its own userns block, so an unconfined helper would hand the restriction to any caller.
- sandboxai pins the helper in srt's settings (`seccomp.applyPath`), so srt runs the file the profile names. On Linux a missing helper blocks the run (srt would run without its Unix-socket filter; ADR 0004).
- Refused: bubblewrap not root-owned, another AppArmor profile naming it, a helper with the wrong hash.

## Rejected
- The sysctl as the main fix: off for every program.
- Profiles that only grant `userns` (`flags=(unconfined)`): bwrap and the helper became ways around the restriction for any program.
- Pointing the profile at srt's npm package: often user-writable.
- Ubuntu's own `bwrap-userns-restrict`: what bwrap starts gets no capabilities, and the profile stacks on the helper's, so the helper's nested user namespace fails.
- Setuid bubblewrap: the helper still needs a profile, and srt's `--disable-userns` fallback refuses a setuid bwrap.
- Landlock + seccomp (no namespaces, no root step): a second engine, against hard requirement 5 (srt only). Revisit if that changes.

## Open: Ubuntu 25.04+ ship a bwrap profile
25.04 ships `/etc/apparmor.d/bwrap-userns-restrict` in the `apparmor` package (24.04: only in `apparmor-profiles`, not loaded). The install refuses next to another bwrap profile, so on a stock 25.04+ host it stops. Candidate fix: AppArmor 4.1's `priority=` flag, so our profile wins the attachment instead of refusing; unverified. CI `escape-ubuntu-vm` (QEMU/KVM, 25.04 and 26.04 cloud images) runs the install and escape tests there; `continue-on-error` until the fix lands.

## Consequences
- After an srt upgrade the versioned copy is missing; `doctor` asks to run the script again. A srt bump updates `SrtVersion`, `SeccompHelperSHA256` and the CI npm lines (a test fails on a stale hash).
- bwrap's and the helper's own code still act for any local caller, as with a setuid bubblewrap; what they start is confined.
- Users run a root script from sandboxai; it is short and printed for review first.
- sandboxai pins `SrtVersion`, so the reinstall is due only after upgrading sandboxai to a release that bumps it; doctor's hint should say so.
