#!/bin/sh
# Walk the stock CLI's whole command tree (every "Commands:" section, from
# rex --help down) and compare each page of help with openrex's, byte for
# byte after replacing the program name: "rex" the command becomes
# "openrex" everywhere, while Lua API names (rex.bind, rex.call, rex.on,
# rex.args, rex.action), the xterm-rex terminal type, systemd unit and PAM
# service names, the ssh guard file and Rex's configuration paths stay as
# they are. Lines marked "(OpenRex only)" are OpenRex additions and are
# dropped from its pages first. Pages listed in $deviations differ on
# purpose and are reported, not failed.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-help.XXXXXX)
trap 'rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state" XDG_DATA_HOME="$dir/data" XDG_RUNTIME_DIR="$dir/run"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_TOKEN OPENREX_URL

# Pages that differ because OpenRex genuinely lacks the feature. Each
# entry: page, then the reason.
deviations='
'

norm() {
  # $1 = side. Reads help on stdin. Rex's prose becomes OpenRex's: the
  # command name changes, product mentions stay. OpenRex-only lines and
  # flags drop out of our side.
  if [ "$1" = ours ]; then
    sed -e '/(OpenRex only)/d'
  else
    perl -pe 's{(\brex\.(?:bind|unbind|call|on|args|action|host|exec|wait|emit|client)\b|\bxterm-rex\b|\brex\.socket\b|\brex\.service\b|50-rex\.conf|/tmp/rex\.sock|\brex-login-server\b|\$XDG_CONFIG_HOME/rex\b|~/\.config/rex\b|%AppData%\\rex\b|\brex/init\.lua|/etc/rex/|/usr/local/etc/rex/|/run/rex\b|/var/run/rex\b|for --tailscale \(default rex\))}{push @k, $1; "\0$#k\0"}ge; s/\brex\b/openrex/g; s/\0(\d+)\0/$k[$1]/g; @k = ()'
  fi
}

page() { # words...
  if [ $# -eq 0 ]; then echo root; else echo "$*"; fi
}

show_diffs=${SHOW_DEVIATIONS:-}
walk() {
  "$rex" "$@" --help >"$dir/ref.txt" 2>&1 || :
  "$openrex" "$@" --help >"$dir/ours.txt" 2>&1 || :
  norm ref <"$dir/ref.txt" >"$dir/ref.norm"
  norm ours <"$dir/ours.txt" >"$dir/ours.norm"
  name=$(page "$@")
  total=$((total + 1))
  if ! diff -u "$dir/ref.norm" "$dir/ours.norm" >"$dir/diff"; then
    if printf '%s\n' "$deviations" | tr '|' '\n' | grep -qxF "$name"; then
      deviated=$((deviated + 1)); echo "== deviation: rex $name"; [ -n "$show_diffs" ] && cat "$dir/diff"
    else
      failed=$((failed + 1)); echo "== FAIL: rex $name"; cat "$dir/diff"
    fi
  fi
  for sub in $(awk '/^(Commands|Common commands|Layout|Resources|Automation|Server|Other):$/{s=1;next} /^$/{s=0} s&&/^  [a-z]/{sub(/,$/,"",$1); print $1}' "$dir/ref.txt"); do
    [ "$sub" = help ] && continue
    walk "$@" "$sub"
  done
}

total=0 failed=0 deviated=0
walk
# help, help COMMAND and -h reach the same pages.
for args in "help" "help session ls" "help server start" "-h"; do
  set -- $args
  "$rex" "$@" >"$dir/ref.txt" 2>&1 || :
  "$openrex" "$@" >"$dir/ours.txt" 2>&1 || :
  norm ref <"$dir/ref.txt" >"$dir/ref.norm"; norm ours <"$dir/ours.txt" >"$dir/ours.norm"
  total=$((total + 1))
  diff -u "$dir/ref.norm" "$dir/ours.norm" >"$dir/diff" || case "$args" in
    *) failed=$((failed + 1)); echo "== FAIL: rex $args"; cat "$dir/diff" ;;
  esac
done
echo "help pages: $total compared, $deviated documented deviations, $failed failures"
[ "$failed" -eq 0 ]
