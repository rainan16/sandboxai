#!/usr/bin/env bash
# Run sandboxai on Linux from a Mac: a podman/docker container with srt, bubblewrap, socat.
# Usage (from the repo root):
#   .claude/skills/run-sandboxai/linux/linux.sh                 # smoke.sh inside Linux
#   .claude/skills/run-sandboxai/linux/linux.sh --escape        # + doctor --test
#   .claude/skills/run-sandboxai/linux/linux.sh shell           # interactive shell, repo copied to ~/sandboxai
#   .claude/skills/run-sandboxai/linux/linux.sh exec CMD...     # one command in ~/sandboxai (built)
#   DISTRO=arch .claude/skills/run-sandboxai/linux/linux.sh --escape   # Arch (Omarchy's base); also fedora
# DISTRO: debian (default, Containerfile), arch, fedora (Containerfile.DISTRO).
# The repo is mounted read-only and copied inside (without bin/), so the host's
# bin/sandboxai stays a macOS binary. Exit code = the inner command's.
set -u
cd "$(dirname "$0")/../../../.." || exit 1
HERE=.claude/skills/run-sandboxai/linux
DISTRO=${DISTRO:-debian}
case $DISTRO in
debian) FILE=$HERE/Containerfile ;;
arch | fedora) FILE=$HERE/Containerfile.$DISTRO ;;
*) echo "DISTRO must be debian, arch or fedora" >&2; exit 2 ;;
esac
IMAGE=sandboxai-linux-test-$DISTRO
ENGINE=${ENGINE:-$(command -v podman || command -v docker)}
[ -n "$ENGINE" ] || { echo "need podman or docker" >&2; exit 2; }

if ! "$ENGINE" info >/dev/null 2>&1; then
	echo "$ENGINE is not running (podman: podman machine start)" >&2; exit 2
fi
"$ENGINE" build -q -t "$IMAGE" -f "$FILE" "$HERE" >/dev/null || exit 2

prep='tar -C /src --exclude=./bin -cf - . | (mkdir -p ~/sandboxai && tar -C ~/sandboxai -xf -) && cd ~/sandboxai'
q() { [ $# -gt 0 ] && printf "%q " "$@"; }
tty=()
[ -t 0 ] && tty=(-it)
case ${1:-} in
shell) inner="$prep && make -s build && exec bash" ;;
exec)  shift; inner="$prep && make -s build && $(q "$@")" ;;
*)     inner="$prep && .claude/skills/run-sandboxai/smoke.sh $(q "$@")" ;;
esac
run=(bash -c "$inner")
# On a WSL2 host the container shares its kernel, so sandboxai would detect
# WSL2 and fail the drive tests (no Windows drives in a container). Mask the
# release as root, then drop to node: the container tests plain Linux, as
# from a Mac. WSL2 itself is covered by smoke.sh on the host.
if uname -r | grep -qi microsoft; then
	mask='sed "s/-microsoft[^ ]*//I" /proc/sys/kernel/osrelease >/tmp/osrelease &&
mount --bind /tmp/osrelease /proc/sys/kernel/osrelease &&
exec setpriv --reuid=node --regid=node --init-groups env HOME=/home/node USER=node bash -c "$1"'
	run=(--user root "$IMAGE" bash -c "$mask" _ "$inner")
else
	run=("$IMAGE" "${run[@]}")
fi
# --privileged: bwrap needs user/mount/net namespaces inside the container.
exec "$ENGINE" run --rm ${tty[@]+"${tty[@]}"} --privileged -v "$PWD:/src:ro" "${run[@]}"
