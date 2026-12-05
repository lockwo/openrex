#!/bin/sh
# Run the unmodified Rex CLI against OpenRex via a private local socket.
# Requires an installed (or extracted) revision-31 rex binary, jq, and sh.
set -eu
rex=${1:?path to Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-control.XXXXXX)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset OPENREX_TOKEN OPENREX_URL REX_SERVER REX_BLOCK REX_SESSION REX_WINDOW REX_CLIENT
"$openrex" server run --listen "unix://$dir/rex.sock" --http-listen 127.0.0.1:0 --restore=false >"$dir/log" 2>&1 & pid=$!
for i in $(seq 1 100); do
  [ -S "$dir/rex.sock" ] && grep -q ' OpenRex web client ' "$dir/log" && break
  kill -0 "$pid" || { cat "$dir/log" >&2; exit 1; }; sleep .05
done
export OPENREX_URL=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$dir/log")
r() { "$rex" --autostart=false --timeout 5s -S "unix://$dir/rex.sock" "$@"; }
r ls --json | jq -e '.sessions == []' >/dev/null
r api list -q | grep -Fx session.resize_pane >/dev/null
session=$(r new work --shell=none -- /bin/sh)
"$openrex" ls --json | jq -e --arg id "$session" 'any(.sessions[];.session_id==$id and .label=="work")' >/dev/null
status=0
r run -s work --split=below --keep-open --shell=none --label check --wait -- /bin/sh -c 'printf "native:%s\n" "$1"; exit 7' check 'two words' >"$dir/block" || status=$?
[ "$status" = 7 ] || { echo "rex run returned $status, expected child status 7" >&2; exit 1; }
status=0; r wait check || status=$?; [ "$status" = 7 ]
r capture -b check --trim >"$dir/native"; "$openrex" capture -b check --trim >"$dir/ours"
printf 'native:two words\n' | cmp - "$dir/native"; cmp "$dir/native" "$dir/ours"
# The official CLI must also see a process created by the independent client.
# A failed command closes its block when it exits (as in Rex), so keep it open
# to capture its output afterwards.
block=$("$openrex" run -s work --label reader --keep-open -- /bin/sh -c 'read -r answer; printf "received:%s\n" "$answer"; exit 19')
r send -b "$block" 'hello from rex'; r send-key -b "$block" enter
status=0; "$openrex" wait "$block" || status=$?; [ "$status" = 19 ]
r capture -b "$block" --trim | grep -Fx 'received:hello from rex' >/dev/null
r session inspect work --json | jq -e '.clients|length>0' >/dev/null
"$openrex" do -s work -b check -e 'return assert(rex.block.call("com.superlogical.terminal","format",{trim=true})).content' | jq -e '.=="native:two words"' >/dev/null
"$openrex" do -s work -e 'return assert(rex.session.set_label{label="renamed"})' | jq -e '.revision>0' >/dev/null
r ls --json | jq -e '.sessions[0].label=="renamed"' >/dev/null
echo 'Unmodified Rex CLI: session creation, split argv, wait/exit replay, capture, input, and cross-client identity passed.'
