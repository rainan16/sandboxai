#!/bin/bash
# Escape tests with sandboxai's AppArmor policy in an Ubuntu VM (QEMU/KVM on
# the runner), for releases GitHub does not host (24.04 and 26.04 run on
# hosted runners); a container cannot load AppArmor profiles. 25.04+ ship
# Ubuntu's own bwrap-userns-restrict profile, 24.04 does not (gaps P9,
# ADR 0014).
#   escape-ubuntu-vm.sh VERSION CODENAME   e.g. 25.04 plucky
# Needs: bin/sandboxai (linux/amd64), node with srt installed globally
# (setup-node + npm i -g), qemu-system-x86, cloud-image-utils, /dev/kvm.
set -euo pipefail
version=$1 codename=$2
work=$(mktemp -d)
cd "$work"

base=https://cloud-images.ubuntu.com/releases/$codename/release
img=ubuntu-$version-server-cloudimg-amd64.img
curl -fsSLO "$base/$img"
curl -fsSL "$base/SHA256SUMS" | grep " \*$img\$" | sed 's/ \*/  /' | sha256sum -c -
qemu-img resize "$img" 10G

ssh-keygen -q -t ed25519 -N '' -f key
cat > user-data <<EOF
#cloud-config
users:
  - name: ci
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: [$(cat key.pub)]
packages: [bubblewrap, socat, ripgrep, netcat-openbsd]
EOF
cloud-localds seed.img user-data

# Node and the pinned srt from the runner, as one tree (npm's bin links are
# relative, so they survive the move to /opt/node).
tar -C "$(dirname "$(dirname "$(command -v node)")")" -czf node.tgz .

qemu-system-x86_64 -enable-kvm -cpu host -m 4096 -smp 2 -nographic \
  -drive "file=$img,if=virtio" -drive "file=seed.img,if=virtio,format=raw" \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net,netdev=n0 \
  > console.log 2>&1 &
trap 'kill %1 2>/dev/null || true' EXIT

ssh_opts=(-i key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR)
for i in $(seq 60); do
  ssh "${ssh_opts[@]}" -p 2222 ci@127.0.0.1 true 2>/dev/null && break
  [ "$i" = 60 ] && { tail -50 console.log; echo "VM did not come up"; exit 1; }
  sleep 5
done

cat > guest.sh <<'EOF'
set -eux
cloud-init status --wait
sudo tar -C /opt -xzf node.tgz --one-top-level=node
export PATH=/opt/node/bin:$PATH
grep PRETTY_NAME /etc/os-release
apparmor_parser --version | head -1
ls /etc/apparmor.d | grep -i bwrap || echo "no bwrap profile shipped"
test "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)" = 1
./sandboxai doctor || true   # shows the namespaces FAIL and its fix
./sandboxai doctor --apparmor-install > apparmor-install.sh
cat apparmor-install.sh
sudo sh apparmor-install.sh
./sandboxai doctor
./sandboxai doctor --test
EOF
scp "${ssh_opts[@]}" -P 2222 "$OLDPWD/bin/sandboxai" node.tgz guest.sh ci@127.0.0.1:
ssh "${ssh_opts[@]}" -p 2222 ci@127.0.0.1 bash guest.sh
