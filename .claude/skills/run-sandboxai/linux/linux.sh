#!/usr/bin/env bash
# Run sandboxai on Linux from a Mac: a podman/docker container with srt, bubblewrap, socat.
# Usage (from the repo root):
#   .claude/skills/run-sandboxai/linux/linux.sh                 # smoke.sh inside Linux
#   .claude/skills/run-sandboxai/linux/linux.sh --escape        # + doctor --test
#   .claude/skills/run-sandboxai/linux/linux.sh shell           # interactive shell, repo copied to ~/sandboxai
#   .claude/skills/run-sandboxai/linux/linux.sh exec CMD...     # one command in ~/sandboxai (built)
# The repo is mounted read-only and copied inside (without bin/), so the host's
# bin/sandboxai stays a macOS binary. Exit code = the inner command's.
set -u
cd "$(dirname "$0")/../../../.." || exit 1
HERE=.claude/skills/run-sandboxai/linux
IMAGE=sandboxai-linux-test
ENGINE=${ENGINE:-$(command -v podman || command -v docker)}
[ -n "$ENGINE" ] || { echo "need podman or docker" >&2; exit 2; }

if ! "$ENGINE" info >/dev/null 2>&1; then
	echo "$ENGINE is not running (podman: podman machine start)" >&2; exit 2
fi
"$ENGINE" build -q -t "$IMAGE" -f "$HERE/Containerfile" "$HERE" >/dev/null || exit 2

prep='tar -C /src --exclude=./bin -cf - . | (mkdir -p ~/sandboxai && tar -C ~/sandboxai -xf -) && cd ~/sandboxai'
q() { [ $# -gt 0 ] && printf "%q " "$@"; }
tty=()
[ -t 0 ] && tty=(-it)
case ${1:-} in
shell) inner="$prep && make -s build && exec bash" ;;
exec)  shift; inner="$prep && make -s build && $(q "$@")" ;;
*)     inner="$prep && .claude/skills/run-sandboxai/smoke.sh $(q "$@")" ;;
esac
# --privileged: bwrap needs user/mount/net namespaces inside the container.
exec "$ENGINE" run --rm ${tty[@]+"${tty[@]}"} --privileged -v "$PWD:/src:ro" "$IMAGE" bash -c "$inner"
