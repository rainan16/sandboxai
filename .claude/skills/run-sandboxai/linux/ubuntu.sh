#!/usr/bin/env bash
# Run sandboxai on a real Ubuntu kernel from a Mac: a Lima VM (AppArmor userns
# restriction on, unlike the podman container), provisioned like CI's escape-linux.
# Usage (from the repo root; REL=24.04 by default, any Lima ubuntu-* template):
#   .claude/skills/run-sandboxai/linux/ubuntu.sh                 # smoke.sh inside Ubuntu
#   .claude/skills/run-sandboxai/linux/ubuntu.sh --escape        # + doctor --test
#   .claude/skills/run-sandboxai/linux/ubuntu.sh shell           # interactive shell in ~/sandboxai (built)
#   .claude/skills/run-sandboxai/linux/ubuntu.sh exec CMD...     # one command in ~/sandboxai (built)
#   .claude/skills/run-sandboxai/linux/ubuntu.sh userns-off      # apply srt's fix (doctor FAILs on 24.04+ until then)
#   .claude/skills/run-sandboxai/linux/ubuntu.sh stop            # stop all sbx-ubuntu-* VMs (kept for next time)
#   .claude/skills/run-sandboxai/linux/ubuntu.sh delete          # remove the VM
#   REL=26.04 .claude/skills/run-sandboxai/linux/ubuntu.sh --escape
# No host folders are mounted: the repo is copied in (without bin/) on every call.
# The VM is kept between calls (first start + provisioning ~3 min).
set -u
cd "$(dirname "$0")/../../../.." || exit 1
REL=${REL:-24.04}
VM=sbx-ubuntu-${REL//./}
SRT_VERSION=$(sed -n 's/^const SrtVersion = "\(.*\)"/\1/p' internal/backend/srt.go)
command -v limactl >/dev/null || { echo "need Lima (brew install lima)" >&2; exit 2; }
sh() { limactl shell --workdir / "$VM" "$@"; }

case ${1:-} in
delete) limactl delete -f "$VM"; exit ;;
stop)   limactl list -q | grep '^sbx-ubuntu-' | xargs -r limactl stop; exit ;; # all releases
esac

if ! limactl list -q 2>/dev/null | grep -qx "$VM"; then
	limactl create -y --name="$VM" --mount-none --cpus=4 --memory=4 "template:ubuntu-$REL" || exit 2
fi
if [ "$(limactl list -f '{{.Status}}' "$VM")" != Running ]; then
	limactl start "$VM" >/dev/null || exit 2
fi

# Same runtime deps as CI: Go 1.24, Node 24, srt, bubblewrap, socat, ripgrep.
# A fake ~/.ssh like a developer machine. Once per VM (marker file).
sh sudo SRT_VERSION="$SRT_VERSION" bash -s <<'EOF' || exit 2
set -eu
[ -e /opt/sbx-provisioned-$SRT_VERSION ] && exit 0
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq bubblewrap socat ripgrep netcat-openbsd curl make git ca-certificates >/dev/null
arch=$(dpkg --print-architecture)
if [ ! -x /usr/local/go/bin/go ]; then
	go=$(curl -fsSL 'https://go.dev/dl/?mode=json&include=all' | grep -o '"go1\.24\.[0-9]*"' | head -1 | tr -d '"')
	curl -fsSL "https://go.dev/dl/$go.linux-$arch.tar.gz" | tar -C /usr/local -xzf -
	ln -sf /usr/local/go/bin/go /usr/local/go/bin/gofmt /usr/local/bin/
fi
if ! command -v node >/dev/null; then
	narch=$arch; [ "$arch" = amd64 ] && narch=x64
	tgz=$(curl -fsSL https://nodejs.org/dist/latest-v24.x/SHASUMS256.txt | grep -o "node-v[0-9.]*-linux-$narch.tar.xz" | head -1)
	curl -fsSL "https://nodejs.org/dist/latest-v24.x/$tgz" | tar -C /usr/local --strip-components=1 -xJf -
fi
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
userns-off) # srt's documented fix, the one doctor names (ADR 0015); test VM only
	# 25.04+: also Ubuntu's bwrap profile.
	exec limactl shell --workdir / "$VM" bash -c 'set -e
		echo kernel.apparmor_restrict_unprivileged_userns=0 | sudo tee /etc/sysctl.d/99-srt-userns.conf >/dev/null && sudo sysctl -q --system
		p=/etc/apparmor.d/bwrap-userns-restrict
		if [ -e $p ]; then sudo ln -sf $p /etc/apparmor.d/disable/ && sudo apparmor_parser -R $p; fi' ;;
shell) exec limactl shell --workdir / "$VM" bash -c 'cd ~/sandboxai && make -s build && exec bash -l' ;;
exec)  shift; exec limactl shell --workdir / "$VM" bash -c "cd ~/sandboxai && make -s build && $(q "$@")" ;;
*)     exec limactl shell --workdir / "$VM" bash -c "cd ~/sandboxai && .claude/skills/run-sandboxai/smoke.sh $(q "$@")" ;;
esac
