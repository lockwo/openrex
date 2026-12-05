#!/bin/sh
# Usage: sh tests/compare-rex.sh /absolute/path/to/rex /absolute/path/to/openrex
# Runs both servers with isolated homes. Neither binary may use its default daemon.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
sandbox=$(mktemp -d /tmp/openrex-parity.XXXXXX)
a= b=
cleanup() { for pid in "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$sandbox"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$sandbox" SHELL=/bin/sh XDG_CONFIG_HOME="$sandbox/config" XDG_STATE_HOME="$sandbox/state"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$sandbox"
unset REX_BLOCK REX_SERVER OPENREX_BLOCK_ID REX_SESSION OPENREX_TOKEN
endpoint=unix://$sandbox/rex.sock
"$rex" server run --listen "$endpoint" --restore=false --state-dir "$sandbox/rex" >"$sandbox/rex.log" 2>&1 & a=$!
"$openrex" server run --listen "unix://$sandbox/openrex.sock" --http-listen 127.0.0.1:0 --restore=false >"$sandbox/openrex.log" 2>&1 & b=$!
for attempt in $(seq 1 200); do
  OPENREX_URL=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$sandbox/openrex.log")
  [ -n "$OPENREX_URL" ] && [ -S "$sandbox/rex.sock" ] && break
  kill -0 "$a" && kill -0 "$b" || { cat "$sandbox"/*.log >&2; exit 1; }
  sleep .05
done
: "${OPENREX_URL:?OpenRex did not start}"; export OPENREX_URL
reference() { "$rex" --autostart=false -S "$endpoint" "$@"; }
candidate() { "$openrex" "$@"; }
for tool in reference candidate; do
  "$tool" new work --shell=none -- /bin/sh >/dev/null
  "$tool" ls --json | jq -er '[.sessions[].label] == ["work"]' >/dev/null
  code=0
  "$tool" run -s work --label tests --split=below --keep-open --shell=none --wait -- /bin/sh -c 'printf "ready: %s\n" "$1"; exit 7' test 'a b' >"$sandbox/$tool.id" || code=$?
  [ "$code" = 7 ] || { echo "$tool run --wait returned $code" >&2; exit 1; }
  code=0; "$tool" wait tests || code=$?; [ "$code" = 7 ] || exit 1
  "$tool" capture -b tests --trim >"$sandbox/$tool.out"
  printf 'ready: a b\n' | cmp - "$sandbox/$tool.out"
  "$tool" run -s work --label named-window-command --keep-open --shell=none --wait -- /bin/sh -c 'printf "window result\n"' >/dev/null
  "$tool" capture -b named-window-command --trim | grep -Fx 'window result' >/dev/null
  echo "$tool: session list, split, literal argv, wait, replayed exit and capture passed"
done
cmp "$sandbox/reference.out" "$sandbox/candidate.out"
