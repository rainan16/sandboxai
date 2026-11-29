#!/usr/bin/env bash
# Run sandboxai on a real Arch kernel from a Mac: a Lima VM, provisioned like
# CI's escape-distro (arch) job. Arch is Omarchy's base.
# Usage (from the repo root):
#   .claude/skills/run-sandboxai/linux/arch.sh                 # smoke.sh inside Arch
#   .claude/skills/run-sandboxai/linux/arch.sh --escape        # + doctor --test
#   .claude/skills/run-sandboxai/linux/arch.sh shell           # interactive shell in ~/sandboxai (built)
#   .claude/skills/run-sandboxai/linux/arch.sh exec CMD...     # one command in ~/sandboxai (built)
#   .claude/skills/run-sandboxai/linux/arch.sh stop            # stop the VM (kept for next time)
#   .claude/skills/run-sandboxai/linux/arch.sh delete          # remove the VM
# x86_64 under QEMU emulation on Apple silicon (needs
# `brew install qemu lima-additional-guestagents`):
# Arch's only current cloud image is x86_64; Lima's aarch64 one is a 2022
# third-party build. Still a real Arch kernel, so bwrap/seccomp results hold,
# but slow (first start + provisioning ~15 min, smoke + escape ~4 min), so
# optional on a Mac, only when asked: CI's escape-distro (arch) covers it.
# No host folders are mounted: the repo is copied in (without bin/) on every call.
set -u
cd "$(dirname "$0")/../../../.." || exit 1
VM=sbx-arch
SRT_VERSION=$(sed -n 's/^const SrtVersion = "\(.*\)"/\1/p' internal/backend/srt.go)
command -v limactl >/dev/null || { echo "need Lima (brew install lima)" >&2; exit 2; }
sh() { limactl shell --workdir / "$VM" "$@"; }

case ${1:-} in
delete) limactl delete -f "$VM"; exit ;;
stop)   limactl stop "$VM"; exit ;;
esac

if ! limactl list -q 2>/dev/null | grep -qx "$VM"; then
	vm=()
	if [ "$(uname -m)" = arm64 ]; then
		command -v qemu-system-x86_64 >/dev/null && ls "$(dirname "$(command -v limactl)")"/../share/lima/lima-guestagent.Linux-x86_64* >/dev/null 2>&1 ||
			{ echo "need QEMU and Lima's x86_64 guest agent (brew install qemu lima-additional-guestagents)" >&2; exit 2; }
		vm=(--arch=x86_64 --vm-type=qemu)
	fi
	limactl create -y --name="$VM" --mount-none --cpus=4 --memory=4 ${vm[@]+"${vm[@]}"} template:archlinux || exit 2
fi
if [ "$(limactl list -f '{{.Status}}' "$VM")" != Running ]; then
	limactl start --timeout=30m "$VM" >/dev/null || exit 2
fi

# Same runtime deps as Containerfile.arch (and so CI's escape-distro):
# rolling Arch packages, srt pinned. `which`: srt finds its tools with it (P10).
# A fake ~/.ssh like a developer machine. Once per VM (marker file).
sh sudo SRT_VERSION="$SRT_VERSION" bash -s <<'EOF' || exit 2
set -eu
[ -e /opt/sbx-provisioned-$SRT_VERSION ] && exit 0
pacman -Syu --noconfirm --needed go nodejs npm bubblewrap socat ripgrep \
	openbsd-netcat curl make git ca-certificates util-linux which >/dev/null
pacman -Scc --noconfirm >/dev/null
npm i -g -s "@anthropic-ai/sandbox-runtime@$SRT_VERSION"
touch /opt/sbx-provisioned-$SRT_VERSION
EOF
sh bash -c 'mkdir -p ~/.ssh && [ -e ~/.ssh/id_test ] || echo secret > ~/.ssh/id_test
	[ -e ~/.gitconfig ] || { git config --global user.name "Sandbox Test" && git config --global user.email test@example.com &&
		git config --global credential.helper "store --file ~/.fake-credentials"; }'

# Copy the repo in fresh (the host's bin/ is a macOS binary).
COPYFILE_DISABLE=1 tar --exclude=./bin -cf - . |
	sh bash -c 'rm -rf ~/sandboxai && mkdir -p ~/sandboxai && tar -C ~/sandboxai -xf - 2>/dev/null' || exit 2

q() { [ $# -gt 0 ] && printf "%q " "$@"; }
case ${1:-} in
shell) exec limactl shell --workdir / "$VM" bash -c 'cd ~/sandboxai && make -s build && exec bash -l' ;;
exec)  shift; exec limactl shell --workdir / "$VM" bash -c "cd ~/sandboxai && make -s build && $(q "$@")" ;;
*)     exec limactl shell --workdir / "$VM" bash -c "cd ~/sandboxai && .claude/skills/run-sandboxai/smoke.sh $(q "$@")" ;;
esac
