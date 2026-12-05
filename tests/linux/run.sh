#!/bin/sh
# Usage: sh tests/linux/run.sh [--shell] [CHECK...]
#
# Boots a disposable Debian 13 arm64 VM with vfkit (Apple's Virtualization
# framework), builds OpenRex inside it, and runs tests/linux/guest.sh as root:
# the platform-neutral compare scripts, state directories that machines share
# over NFS, the $BROWSER helpers, `server install` under systemd user units,
# and the login server, each against the pinned Linux build of Rex. Exits with
# the guest's status.
#
# Runs on an Apple silicon Mac. Everything it downloads is pinned by digest and
# cached in $OPENREX_LINUX_CACHE (default $TMPDIR/openrex-linux-cache). The VM
# uses NAT networking only, and nothing listens on the host. Its disk and the
# directory it shares are deleted on exit, but first the guest's results, a
# full log of each check, are copied to $OPENREX_LINUX_LOGS (default
# /tmp/openrex-linux-last), replacing those of the previous run.
#
# CHECK names limit the run to those checks, as guest.sh reports them
# (compare-input.sh, compare-nfs, check-install); the ".sh" is optional.
#
# --shell keeps the VM running instead of running the checks, and prints the
# ssh command that reaches it. Power the VM off from inside to end the run.
set -eu
umask 077
mode=check
case "${1:-}" in
  --shell) mode=shell; shift ;;
  -*) echo "usage: sh tests/linux/run.sh [--shell] [CHECK...]" >&2; exit 2 ;;
esac
[ "$mode" = check ] || [ $# = 0 ] || { echo "usage: sh tests/linux/run.sh [--shell] [CHECK...]" >&2; exit 2; }
[ "$(uname -s)/$(uname -m)" = Darwin/arm64 ] || { echo "tests/linux/run.sh needs an Apple silicon Mac" >&2; exit 2; }

repo=$(cd "$(dirname "$0")/../.." && pwd -P)
cache=${OPENREX_LINUX_CACHE:-${TMPDIR:-/tmp}/openrex-linux-cache}
logs=${OPENREX_LINUX_LOGS:-/tmp/openrex-linux-last}
# The full suite takes a little over an hour on a 2-CPU guest.
timeout=${OPENREX_LINUX_TIMEOUT:-7200}

# Pinned inputs. REX is the stable Linux arm64 release of Rex 1.0.0 build 2275.
VFKIT_URL=https://github.com/crc-org/vfkit/releases/download/v0.6.4/vfkit
VFKIT_SHA256=0ed83fc8ca7aa708598835480dba1362406aa7cd1dab3b27464eb76327d9652d
DEBIAN_URL=https://cloud.debian.org/images/cloud/trixie/20261130-2678/debian-13-generic-arm64-20261130-2678.tar.xz
DEBIAN_SHA512=0f2ed164c87601f9682a43fc286ba1e0687d959c61ebe17b225ce635936be8e15a348bd4647b26c2efd84c9ba75aced8e8bea92d960b218267dc4d665a125779
GO_URL=https://go.dev/dl/go1.27.4.linux-arm64.tar.gz
GO_SHA256=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92
REX_URL=https://blob.superlogical.com/download/rex/stable/fd6318a2a8b1aeb29f554dc25d55aaaa8febbdb0/rex-linux-arm64.tar.gz
REX_SHA256=8668f9a895c444e18c6df83094e290cdb920c5ae7cbc92eb4d3e12fc10d05cea
# The Debian package of the same build, for its units and PAM policy.
REX_DEB_URL=https://pkgs.superlogical.com/rex/apt/pool/main/r/rex/rex_1.0.1_arm64.deb
REX_DEB_SHA256=17e27134ab9568cac696ab0661597b4d7789d606fb035dc684b6e2d9e86f280a

mkdir -p "$cache"
work=$(mktemp -d /tmp/openrex-linux.XXXXXX)
vm=
cleanup() {
  if [ -n "$vm" ] && kill -0 "$vm" 2>/dev/null; then
    kill "$vm" 2>/dev/null || :
    for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$vm" 2>/dev/null || break; sleep 1; done
    kill -9 "$vm" 2>/dev/null || :
  fi
  if [ "$mode" = check ] && [ -d "$work/share/out" ]; then
    rm -rf "$logs" && cp -R "$work/share/out" "$logs" && echo "full logs of the checks: $logs" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# fetch URL ALGORITHM DIGEST prints the cached path of URL, downloading and
# checking it first if needed.
fetch() {
  file=$cache/$(basename "$1")
  if [ ! -f "$file" ] || ! printf '%s  %s\n' "$3" "$file" | shasum -a "$2" -c - >/dev/null 2>&1; then
    echo "downloading $1" >&2
    curl -fsSL --retry 3 -o "$file.part" "$1"
    printf '%s  %s\n' "$3" "$file.part" | shasum -a "$2" -c - >/dev/null || { echo "checksum mismatch for $1" >&2; rm -f "$file.part"; exit 1; }
    mv "$file.part" "$file"
  fi
  printf '%s\n' "$file"
}

vfkit=$(fetch "$VFKIT_URL" 256 "$VFKIT_SHA256"); chmod 755 "$vfkit"
debian=$(fetch "$DEBIAN_URL" 512 "$DEBIAN_SHA512")
golang=$(fetch "$GO_URL" 256 "$GO_SHA256")
rex=$(fetch "$REX_URL" 256 "$REX_SHA256")
deb=$(fetch "$REX_DEB_URL" 256 "$REX_DEB_SHA256")

disk=$cache/debian-$DEBIAN_SHA512.raw
if [ ! -f "$disk" ]; then
  mkdir "$work/unpack"
  tar -xJf "$debian" -C "$work/unpack" disk.raw
  mv "$work/unpack/disk.raw" "$disk"
fi
# An APFS clone costs nothing until the VM writes to it.
cp -c "$disk" "$work/disk.raw" 2>/dev/null || cp "$disk" "$work/disk.raw"
truncate -s 24G "$work/disk.raw" 2>/dev/null || mkfile -n 24g "$work/disk.raw"

# The shared directory holds the source (with its modules vendored and
# libghostty-vt built for the guest, so the VM needs no Go proxy or Zig),
# the toolchain, Rex, and the guest's results.
share=$work/share
mkdir -p "$share/src" "$share/out" "$share/rex"
sh "$repo/tools/ghostty/build.sh" linux arm64
# Tracked files deleted in the working tree stay out.
(cd "$repo" && { git ls-files -co --exclude-standard | while IFS= read -r f; do [ -e "$f" ] && printf '%s\0' "$f"; done; printf 'web/dist\0internal/server/ghosttyvt/lib/include\0internal/server/ghosttyvt/lib/linux_arm64\0'; } | tar --null -T - -cf -) | tar -xf - -C "$share/src"
(cd "$share/src" && GOFLAGS=-mod=mod go mod vendor)
cp "$golang" "$share/go.tar.gz"
tar -xzf "$rex" -C "$share/rex" rex
cp "$deb" "$share/rex/rex.deb"
chmod -R a+rX "$share"
printf '%s\n' "$mode" > "$share/mode"
printf '%s\n' "$*" > "$share/checks"

if [ "$mode" = shell ]; then
  ssh-keygen -q -t ed25519 -N '' -C openrex-linux -f "$work/key"
  key=$(cat "$work/key.pub")
  keys="ssh_authorized_keys: ['$key']"
else
  keys="ssh_authorized_keys: []"
fi
cat > "$work/user-data" <<EOF
#cloud-config
hostname: openrex-linux
disable_root: false
users:
  - name: root
    lock_passwd: true
    $keys
ssh_pwauth: false
runcmd:
  - [sh, -c, 'mkdir -p /mnt/share && mount -t virtiofs share /mnt/share && exec sh /mnt/share/src/tests/linux/boot.sh']
EOF
printf 'instance-id: openrex-linux-%s\nlocal-hostname: openrex-linux\n' "$(date +%s)" > "$work/meta-data"

"$vfkit" --cpus 2 --memory 4096 \
  --bootloader "efi,variable-store=$work/efi-vars,create" \
  --device "virtio-blk,path=$work/disk.raw" \
  --device virtio-net,nat \
  --device virtio-rng \
  --device "virtio-serial,logFilePath=$work/console.log" \
  --device "virtio-fs,sharedDir=$share,mountTag=share" \
  --cloud-init "$work/user-data,$work/meta-data" \
  >"$work/vfkit.log" 2>&1 &
vm=$!

started=$(date +%s)
shown=0
while kill -0 "$vm" 2>/dev/null; do
  if [ "$mode" = shell ] && [ "$shown" = 0 ] && [ -s "$share/out/address" ]; then
    echo "ssh -i $work/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@$(cat "$share/out/address")"
    shown=1
  fi
  if [ "$mode" = check ] && [ $(($(date +%s) - started)) -gt "$timeout" ]; then
    echo "the VM did not finish within ${timeout}s" >&2
    break
  fi
  sleep 2
done
if [ -f "$share/out/guest.log" ]; then cat "$share/out/guest.log"; fi
if [ ! -s "$share/out/status" ]; then
  echo "the guest did not report a result" >&2
  tail -n 40 "$work/vfkit.log" "$work/console.log" >&2 2>/dev/null || :
  exit 1
fi
exit "$(cat "$share/out/status")"
