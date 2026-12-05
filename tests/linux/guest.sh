#!/bin/sh
# Runs as root inside the VM that tests/linux/run.sh boots. $1 is the shared
# directory: src/ (the source, modules vendored), go.tar.gz and rex/rex, and
# checks, the names of the checks to run, all of them if it is empty or
# missing. $CHECKS overrides it.
# Each check runs Rex and OpenRex through the same steps and compares them.
# The exit status is the number of checks that failed. The full log of each
# check is in out/NAME.log.
set -eu
share=${1:?shared directory}
export DEBIAN_FRONTEND=noninteractive
# The VM's first-boot runner starts this without HOME; Go keeps its build
# cache there.
export HOME=/root
echo "== setup"
apt-get -qq update
apt-get -qq install -y --no-install-recommends gcc libc6-dev jq perl curl ca-certificates zsh python3 nfs-kernel-server nfs-common >/dev/null
rm -rf /usr/local/go && tar -xzf "$share/go.tar.gz" -C /usr/local
install -d -m 755 /opt/openrex
install -m 755 "$share/rex/rex" /opt/openrex/rex
rm -rf /opt/openrex/src && cp -R "$share/src" /opt/openrex/src
(cd /opt/openrex/src && CGO_ENABLED=1 GOFLAGS=-mod=vendor /usr/local/go/bin/go build -p 2 -trimpath -buildvcs=false -o /opt/openrex/openrex .)
chmod -R a+rX /opt/openrex
echo "Rex Linux arm64 sha256: $(sha256sum /opt/openrex/rex | cut -d' ' -f1)"
rm -rf /opt/rexdeb && dpkg-deb -x "$share/rex/rex.deb" /opt/rexdeb
cmp /opt/rexdeb/usr/bin/rex /opt/openrex/rex
export REX_DEB_ROOT=/opt/rexdeb
# The checks run as alice, a regular account, never as root.
# Its login shell is zsh, as on macOS, so that isolate-shell.sh can keep a
# terminal's programs inside each test through ZDOTDIR: bash and dash
# logins reset PATH from /etc/profile.
id alice >/dev/null 2>&1 || useradd -m -s /usr/bin/zsh -u 1000 alice
usermod -s /usr/bin/zsh alice
# Rex refuses an upload that would leave less than 2 GiB free, and /tmp,
# where the compare scripts work, is a tmpfs of half the VM's memory.
# A tmpfs takes memory only for what is written, so a larger size costs
# nothing.
if [ "$(stat -f -c %T /tmp)" = tmpfs ]; then mount -o remount,size=16G /tmp; fi
[ "${2:-}" = --setup-only ] && exit 0

failed=0
checks=${CHECKS-$(cat "$share/checks" 2>/dev/null || :)}
# check NAME COMMAND... runs one check and reports it.
check() {
  name=$1; shift
  if [ -n "$checks" ]; then
    want=
    for w in $checks; do [ "${w%.sh}" = "${name%.sh}" ] && want=1; done
    [ -n "$want" ] || return 0
  fi
  log=$share/out/$name.log
  if "$@" >"$log" 2>&1; then
    echo "PASS $name"
  else
    echo "FAIL $name"
    tail -n 40 "$log" | sed 's/^/    /'
    failed=$((failed + 1))
  fi
}
# as_alice runs a command as alice with a clean environment, as a login
# would give it, but without a login session.
as_alice() {
  runuser -u alice -- env -i HOME=/home/alice USER=alice LOGNAME=alice SHELL=/bin/sh LANG=C.UTF-8 \
    PATH=/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin GOFLAGS=-mod=vendor GOTOOLCHAIN=local "$@"
}

echo "== compare scripts"
# The stock-CLI compare scripts that do not depend on macOS.
for t in $(cat /opt/openrex/src/tests/linux/compare-scripts); do
  check "$t" as_alice sh "/opt/openrex/src/tests/$t" /opt/openrex/rex /opt/openrex/openrex
done
# Machines sharing a state directory over NFS. It mounts the share and
# stands in for other machines, so it runs as root and drives alice.
check compare-nfs sh /opt/openrex/src/tests/linux/compare-nfs.sh /opt/openrex/rex /opt/openrex/openrex

for c in /opt/openrex/src/tests/linux/check-*.sh; do
  [ -f "$c" ] || continue
  name=$(basename "$c" .sh)
  check "$name" sh "$c" /opt/openrex/rex /opt/openrex/openrex
done

echo "== $failed failed"
exit "$failed"
