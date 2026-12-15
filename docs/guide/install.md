# Install

The README has the short version for macOS. This page covers every platform,
verifying the download, building from source and `sandboxai doctor`.

## Dependencies

srt (Anthropic sandbox-runtime) is the OS-level engine; it needs Node >= 22.12
and ripgrep, on Linux also bubblewrap, socat and `which` (srt finds its tools
with it; minimal Arch and Fedora installs lack it). SandboxAI pins and tests one
srt version.

```bash
# macOS
brew install node ripgrep
npm i -g @anthropic-ai/sandbox-runtime@0.0.83

# Linux / WSL2: Node >= 22.12 from nodesource.com or your distro, then
sudo apt install bubblewrap socat ripgrep        # Debian/Ubuntu
sudo pacman -S bubblewrap socat ripgrep which    # Arch
sudo dnf install bubblewrap socat ripgrep which  # Fedora
npm i -g @anthropic-ai/sandbox-runtime@0.0.83
```

## Release binary

Download the tarball for your platform from the newest release on the
[Releases page](https://github.com/rainan16/sandboxai/releases):
`sandboxai_darwin_arm64.tar.gz` (Apple silicon), `darwin_amd64` (Intel Mac),
`linux_amd64` or `linux_arm64`. `sandboxai version` names the version.

```bash
cd ~/Downloads
tar xzf sandboxai_darwin_arm64.tar.gz
xattr -c sandboxai_darwin_arm64/sandboxai   # macOS only: unsigned, clear the download quarantine
sudo mkdir -p /usr/local/bin
sudo mv sandboxai_darwin_arm64/sandboxai /usr/local/bin/
```

Releases are pre-releases (0.x, may break between minor versions) and the binary is not signed or notarized,
hence the `xattr -c`. To verify the download, compare
`shasum -a 256 sandboxai_*.tar.gz` with `checksums.txt` from the release, or
check its build provenance (built by this repo's release workflow) with the
[GitHub CLI](https://cli.github.com):

```bash
gh attestation verify sandboxai_darwin_arm64.tar.gz -R rainan16/sandboxai
```

Installing outside your home (e.g. `/usr/local/bin`) also makes
`sandboxai help` readable inside the sandbox.

## Ubuntu 24.04+ (most WSL2 installs)

Ubuntu 24.04+ restricts the user namespaces srt needs with AppArmor; the
`namespaces` row of `sandboxai doctor` then prints the one-line fix, srt's
documented one
([srt README](https://github.com/anthropics/sandbox-runtime#platform-specific-dependencies)):
turn the restriction off with a file in `/etc/sysctl.d/`. On 25.04+ it also
disables Ubuntu's `bwrap-userns-restrict` profile, which takes capabilities
from whatever bubblewrap starts even with the restriction off (srt's README
does not cover it; it protects nothing then). This is an srt requirement,
not a sandboxai setting; no narrower AppArmor policy can work (bubblewrap's
no_new_privs, ADR 0015). It is machine-wide; see the trade-off in
[Known limits](known-limits.md#security).

## Check the host: `sandboxai doctor`

```bash
sandboxai doctor          # requirements checklist
sandboxai doctor --test   # also runs the escape tests (about 65 on macOS, 61 on Linux; need curl and OpenBSD netcat)
```

`sandboxai doctor` checks:

- each requirement (srt, Node, ripgrep; macOS: sandbox-exec; Linux: kernel (WSL1 refused), arch, bubblewrap, user namespaces for bubblewrap and srt's seccomp helper, socat, `which`) with the version found
  and the fix for anything missing
- the Claude Code version (warns below the tested version) and auth mode
  (API key, `CLAUDE_CODE_OAUTH_TOKEN`, saved token or login, with its expiry; warns
  when it has expired or the sign-in ends within 3 days; reading the login can
  show the macOS Keychain prompt); warns when your `model` setting is newer than the
  installed Claude Code knows (inside it then assumes a 200k window) and names
  the update command, when no TUI renderer is chosen on the host, and about
  secrets in Claude settings; the OpenCode version when installed, and
  secrets in its config
- herdr, when installed or running sandboxai: its version (warns below 0.9.5,
  which can't resume sandboxed Claude panes after a restart) and whether the
  `sandboxai` on `PATH`, which herdr resumes with, is this one; on Linux and
  WSL2 also a note that sandboxai passes the state of sandboxed panes
- your saved allowances, strict mode and local ports (on Linux, saved local
  ports are a FAIL: runs refuse them); a `HOME` other than your account's
  home (both stay hidden, so tools on `PATH` under your real home fail inside)
- ends with `ready` or `not ready` (exit 1); run inside a sandbox, it only says
  that it checks the host

`--test` also runs the escape tests: reading secrets, writing outside the
project, leaking env or keys, reaching unknown or internal hosts, planting
hooks for the host, reading your real home with another `HOME`.

## Platforms

| Platform | Backend |
|---|---|
| macOS | `srt` 0.0.83 (working) |
| Linux / WSL2 | `srt` Linux path (working: the escape tests pass on Ubuntu 24.04 and 26.04 in CI; a real WSL2 host (Ubuntu 22.04) passed all 37 tests of that time; Ubuntu 24.04+ needs the userns restriction off (srt); local ports not supported yet) |
| Windows | `srt` Windows backend (planned) |
| all (opt-in) | `microvm` (libkrun): deferred, one engine per platform for now (ADR 0010) |

## Build from source

Alternative to the release binary (needs Go 1.24+; the dependencies above
still apply):

```bash
git clone https://github.com/rainan16/sandboxai && cd sandboxai
make build   # -> bin/sandboxai
./bin/sandboxai doctor --test
```

Development and releases: [development.md](development.md).
