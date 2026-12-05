#!/bin/sh
# Usage (as root, in the VM): sh tests/linux/check-install.sh REX OPENREX
# Runs server install and uninstall as alice under her systemd user manager
# with each binary, from the same clean state, and compares what each prints
# (stdout and stderr apart), its exit statuses, the units it writes, what
# systemd then runs, lingering, and server status through the socket unit.
set -eu
rex=${1:?path to Rex}; openrex=${2:?path to OpenRex}
dir=$(mktemp -d /tmp/check-install.XXXXXX)
trap 'rm -rf "$dir"' EXIT
uid=$(id -u alice)

clean() {
  run0 --user=alice --pipe sh -c 'systemctl --user disable --now rex.socket rex.service; rm -rf ~/.config/systemd; systemctl --user daemon-reload' </dev/null >/dev/null 2>&1 || :
  loginctl disable-linger alice 2>/dev/null || :
  loginctl terminate-user alice 2>/dev/null || :
  for _ in $(seq 1 50); do [ -d "/run/user/$uid" ] || break; sleep .1; done
}

# step NAME SHELL-COMMAND runs a command as alice in a login session and
# records its stdout, stderr and status.
step() {
  echo "## $1"
  run0 --user=alice --pipe sh -c "$2" </dev/null >"$dir/o" 2>"$dir/e" && s=0 || s=$?
  echo "-- stdout"; cat "$dir/o"; echo "-- stderr"; cat "$dir/e"; echo "-- status $s"
}

scenario() {
  B=$1
  clean
  echo "## without a user manager"
  su alice -s /bin/sh -c "cd; $B server install" </dev/null >"$dir/o" 2>"$dir/e" && s=0 || s=$?
  echo "-- stdout"; cat "$dir/o"; echo "-- stderr"; cat "$dir/e"; echo "-- status $s"
  su alice -s /bin/sh -c "cd; $B server uninstall" </dev/null >"$dir/o" 2>"$dir/e" && s=0 || s=$?
  echo "-- stdout"; cat "$dir/o"; echo "-- stderr"; cat "$dir/e"; echo "-- status $s"
  step "server flags" "$B server install -- --restore=false; ls ~/.config/systemd/user 2>&1"
  step "install" "$B server install"
  echo "linger: $(loginctl show-user alice -p Linger --value)"
  step "units" 'cat ~/.config/systemd/user/rex.service ~/.config/systemd/user/rex.socket; ls ~/.config/systemd/user/sockets.target.wants'
  step "socket" 'systemctl --user is-enabled rex.socket; systemctl --user is-active rex.socket; systemctl --user is-active rex.service || :'
  step "first connection starts the service" "$B ls >/dev/null; systemctl --user is-active rex.service; systemctl --user show -p Type -p NotifyAccess -p StatusErrno rex.service"
  step "server status" "$B server status | grep -E '^(endpoint|listener|exit-empty|sessions|tailscale):'"
  step "install again" "$B server install"
  step "install --json" "$B server install --json"
  step "uninstall" "$B server uninstall; ls -a ~/.config/systemd/user; systemctl --user is-active rex.socket rex.service || :"
  step "uninstall again" "$B server uninstall; $B server uninstall --json"
  loginctl disable-linger alice
  step "install --user" "$B server install --user; $B server install --user --json"
  echo "linger: $(loginctl show-user alice -p Linger --value)"
  step "uninstall --json" "$B server uninstall --json"
  step "foreign unit" "mkdir -p ~/.config/systemd/user; printf '[Service]\nExecStart=/usr/bin/rex server run\n' >~/.config/systemd/user/rex.service; $B server install; echo s=\$?; $B server install --json; echo s=\$?; $B server uninstall; $B server uninstall --json; cat ~/.config/systemd/user/rex.service; rm ~/.config/systemd/user/rex.service"
  step "ssh-only flag" "$B server install --label x"
  clean
}

scenario "$rex" | sed -e "s#$rex#BIN#g" >"$dir/rex.txt"
scenario "$openrex" | sed -e "s#$openrex#BIN#g" -e 's/openrex/rex/g' >"$dir/openrex.txt"
if diff -u "$dir/rex.txt" "$dir/openrex.txt"; then
  echo "server install and uninstall matched Rex across $(grep -c '^## ' "$dir/rex.txt") steps"
else
  exit 1
fi
