#!/bin/sh
# Usage (as root, in the VM): sh tests/linux/check-login-server.sh REX OPENREX
# Runs each binary's login server under systemd with the package's units and
# PAM policy (from $REX_DEB_ROOT, the unpacked Rex package), and drives both
# with the stock Rex CLI and curl, then OpenRex's with its own CLI: accounts file errors, account choice and
# refusals, a server started as the account in a PAM login session, the
# identity forwarded to it, and reloads. The transcripts must match.
set -eu
rex=${1:?path to Rex}; openrex=${2:?path to OpenRex}
deb=${REX_DEB_ROOT:?unpacked Rex package}
dir=$(mktemp -d /tmp/check-login.XXXXXX)
id bob >/dev/null 2>&1 || { useradd -m -s /bin/bash -u 1001 bob; }
install -m 644 "$deb/etc/pam.d/rex-login-server" /etc/pam.d/rex-login-server
mkdir -p /etc/rex
cleanup() {
  systemctl stop rex-login-server.service 2>/dev/null || :
  rm -f /etc/systemd/system/rex-login-server.service
  systemctl daemon-reload
  rm -rf "$dir"
}
trap cleanup EXIT

# stop_all stops every server and forgets bob's saved sessions: both servers
# restore them, and OpenRex runs the scenario twice, so its second run would
# find the first run's "work" session beside its new one.
stop_all() {
  systemctl stop rex-login-server.service 2>/dev/null || :
  for b in "$rex" "$openrex"; do runuser -u bob -- env XDG_RUNTIME_DIR=/run/user/1001 "$b" --autostart=false server stop >/dev/null 2>&1 || :; done
  pkill -u bob 2>/dev/null || :
  loginctl terminate-user bob 2>/dev/null || :
  for _ in $(seq 1 50); do pgrep -u bob >/dev/null || break; sleep .1; done
  rm -rf /run/rex /home/bob/.local/state/rex /home/bob/.config/openrex
}

accounts() { printf '%s\n' "$1" >/etc/rex/accounts.jsonc; }
# ws [unix] [ACCOUNT] opens /api/control the way a client does and prints
# the status and body of a refusal.
ws() {
  where=--max-time; target=http://127.0.0.1:7297/api/control
  if [ "${1:-}" = unix ]; then shift; where="--unix-socket /run/rex/login-server.sock --max-time"; target=http://rex/api/control; fi
  proto=rex.control.v1; [ -n "${1:-}" ] && proto="rex.control.v1, rex.as.$1"
  curl -s -o "$dir/body" -w '%{http_code} ' $where 5 -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
    -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H "Sec-WebSocket-Protocol: $proto" "$target" || :
  [ -s "$dir/body" ] && jq -cS . "$dir/body" 2>/dev/null || echo
  : >"$dir/body"
}

scenario() {
  B=$1
  stop_all
  echo "## accounts file errors"
  for f in '' '{"version": 2, "accounts": {}}' '{"version": 1, "accounts": {"bob": {"principals": ["peer:abc"]}}}' \
    '{"version": 1, "accounts": {"*": {"principals": ["anonymous"]}}}' '{"version": 1, "accounts": {}, "x": 1}'; do
    printf '%s\n' "$f" >"$dir/a.jsonc"
    timeout 3 "$B" login-server --accounts "$dir/a.jsonc" --runtime-root "$dir/rt" 2>&1 | grep -v ' INFO \| WARN ' || :
  done
  printf '{"version":1,"accounts":{}}\n' >"$dir/a.jsonc"
  runuser -u alice -- "$B" login-server --accounts "$dir/a.jsonc" 2>&1 || echo "status $?"

  sed -e "s#/usr/bin/rex#$B#" -e 's#--pam-service rex-login-server#& --extra-listen 127.0.0.1:7297 --allow-anonymous#' \
    "$deb/usr/lib/systemd/system/rex-login-server.service" >/etc/systemd/system/rex-login-server.service
  systemctl daemon-reload
  accounts '{"version":1,"accounts":{"bob":{"principals":["anonymous","peer:0"]}}}'
  systemctl start rex-login-server.service
  echo "## started: $(systemctl is-active rex-login-server.service)"
  ls -l /run/rex | awk 'NR>1{print $1, $3, $4, $NF}'

  echo "## refusals"
  for conf in \
    '{"version":1,"accounts":{"bob":{"principals":["anonymous"]},"alice":{"principals":["anonymous","peer:0"]}}}' \
    '{"version":1,"accounts":{"*":{"principals":["identified"]},"root":{"principals":["anonymous","peer:0"]}}}' \
    '{"version":1,"accounts":{"nosuch":{"principals":["anonymous"]},"daemon":{"principals":["anonymous"]}}}' \
    '{"version":1,"accounts":{}}'; do
    echo "# $conf"; accounts "$conf"; systemctl reload rex-login-server.service; sleep .3
    for a in "" bob alice root nosuch daemon '*'; do echo "tcp [$a]: $(ws "$a")"; done
    echo "unix []: $(ws unix)"; echo "unix [alice]: $(ws unix alice)"
    "$CLI" -S http://127.0.0.1:7297 ls 2>&1 || :
  done
  echo "## bad reload keeps the policy"
  accounts '{"version":1,"accounts":{"bob":{"principals":["anonymous","peer:0"]}}}'; systemctl reload rex-login-server.service; sleep .3
  accounts '{"version":3}'; systemctl reload rex-login-server.service; sleep .3
  echo "tcp []: $(ws)"
  accounts '{"version":1,"accounts":{"bob":{"principals":["anonymous","peer:0"]}}}'; systemctl reload rex-login-server.service; sleep .3

  echo "## account server"
  "$CLI" -S http://bob@127.0.0.1:7297 new work --shell=none -- /bin/sh | sed 's/session:.*/session:ID/'
  "$CLI" -S http://127.0.0.1:7297 ls | awk '{print $1}'
  "$CLI" -S http://127.0.0.1:7297 run -s work --label who --keep-open --shell=none --wait -- /bin/sh -c 'id -un; echo "$HOME $USER $LOGNAME $SHELL"; echo "XDG_RUNTIME_DIR=$XDG_RUNTIME_DIR"; echo "READY_FD=${REX_SERVER_READY_FD-unset}"' >/dev/null
  "$CLI" -S http://127.0.0.1:7297 capture -b who --trim
  "$CLI" -S http://127.0.0.1:7297 whoami --json | jq -cS '{principal: (.principal | del(.remote_addr)), account}'
  "$CLI" -S unix:///run/rex/login-server.sock whoami --json | jq -cS '{principal: (.principal | del(.pid)), account}'
  "$CLI" -S unix:///run/rex/login-server.sock server status --json | jq -cS '[.listeners[] | {endpoint, transport, admission}], .exit_empty'
  ps -o user=,args= -u bob | grep "server run" | sed "s#$B#BIN#"
  ls /run/user/1001/rex | grep sock
  s=$(loginctl list-sessions --no-legend | awk '$3=="bob" && $6=="user" {print $1; exit}')
  loginctl show-session "$s" -p TTY -p Remote -p RemoteHost -p RemoteUser -p Service -p Class -p Type
  echo "## the forwarded identity must name the account"
  curl -s --unix-socket /run/user/1001/rex/login-server.sock http://rex/api/server/status; echo

  echo "## unavailable accounts"
  chage -E 0 bob; echo "expired: $(ws bob)"; chage -E -1 bob
  usermod -s /bin/false bob; echo "false shell: $(ws bob)"; usermod -s /bin/bash bob

  echo "## log"
  journalctl -u rex-login-server.service -o cat --no-pager -q _SYSTEMD_INVOCATION_ID="$(systemctl show -p InvocationID --value rex-login-server.service)" |
    grep -E 'login server (starting|refused|admitted)|account policy|launched account server|account server (started|startup)' |
    sed -E -e 's/^[0-9/]+ [0-9:]+ //' -e 's/pid=[0-9]+/pid=N/g' -e 's/remote=127\.0\.0\.1:[0-9]+/remote=127.0.0.1:P/g' -e 's/ duration=[^ ]+//'
  stop_all
}

CLI=$rex scenario "$rex" | sed -e "s#$rex#BIN#g" >"$dir/rex.txt"
CLI=$rex scenario "$openrex" | sed -e "s#$openrex#BIN#g" -e 's/openrex/rex/g' >"$dir/openrex.txt"
# OpenRex's CLI as the client: rex.as.ACCOUNT from http://ACCOUNT@host, and
# the login server's socket, as Rex's CLI reaches them.
CLI=$openrex scenario "$openrex" | sed -e "s#$openrex#BIN#g" -e 's/openrex/rex/g' >"$dir/openrex-cli.txt"
if diff -u "$dir/rex.txt" "$dir/openrex.txt" && diff -u "$dir/rex.txt" "$dir/openrex-cli.txt"; then
  echo "the login server matched Rex across $(grep -c '^## ' "$dir/rex.txt") steps, with the stock CLI and OpenRex's"
else
  exit 1
fi
