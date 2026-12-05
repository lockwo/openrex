#!/bin/sh
# Compare how the reference Rex server and OpenRex answer the questions a
# program asks its terminal (device attributes, XTVERSION, mode, color,
# cursor and size reports, XTGETTCAP, DECRQSS and the ones neither answers).
# tests/queryprobe sends each in a pane of each server and records the
# replies, first with no client attached and then while a client reads the
# terminal's data stream as Rex.app does without answering anything, so a
# reply the server sends twice or leaves to the client shows. XTVERSION's
# version is each server's own TERM_PROGRAM_VERSION.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
abs() { (cd "$(dirname "$1")" && printf '%s/%s\n' "$(pwd)" "$(basename "$1")"); }
rex=$(abs "$rex"); openrex=$(abs "$openrex")
dir=$(mktemp -d /tmp/openrex-queries.XXXXXX)
pids=
cleanup() { for pid in $pids; do kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_TOKEN OPENREX_URL REX_TERM TERM_PROGRAM
(cd "$(dirname "$0")/.." && go build -o "$dir/queryprobe" ./tests/queryprobe && go build -o "$dir/rexapp" ./tests/rexapp)
export SHELL=/bin/sh HOME="$dir" XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state" XDG_DATA_HOME="$dir/data"
export XDG_RUNTIME_DIR="$dir/run" REX_RUNTIME_DIR="$dir/run"
mkdir -p "$dir/run"; chmod 700 "$dir/run"
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"

status=0
for side in ref ours; do
  case $side in ref) bin=$rex ;; ours) bin=$openrex ;; esac
  sock=$dir/$side.sock
  "$bin" server run --listen "unix://$sock" --restore=false --state-dir "$dir/$side-state" >"$dir/$side.log" 2>&1 & server=$!
  pids="$pids $server"
  for i in $(seq 1 160); do [ -S "$sock" ] && break; kill -0 "$server" || { cat "$dir/$side.log" >&2; exit 1; }; sleep .05; done
  r() { "$rex" --autostart=false --timeout 5s -S "unix://$sock" "$@"; }
  for mode in alone client; do
    out=$dir/$side.$mode.txt go=$dir/$side.$mode.go
    r new "$mode" --shell=none -- /bin/sh -c 'stty raw -echo; until [ -e "$1" ]; do sleep .05; done; exec "$2" "$3"' sh "$go" "$dir/queryprobe" "$out" >/dev/null
    app=
    if [ "$mode" = client ]; then
      "$dir/rexapp" -socket "$sock" -label browser -stream >"$dir/$side.app" 2>&1 & app=$!
      pids="$pids $app"
      for i in $(seq 1 100); do grep -q '^streaming$' "$dir/$side.app" && break; kill -0 "$app" || { cat "$dir/$side.app" >&2; exit 1; }; sleep .05; done
      grep -q '^streaming$' "$dir/$side.app" || { echo "$side: the client never streamed" >&2; exit 1; }
    fi
    : >"$go"
    for i in $(seq 1 600); do [ -s "$out" ] && break; sleep .1; done
    [ -s "$out" ] || { echo "$side $mode: no replies recorded" >&2; r capture -s "$mode" >&2 || :; exit 1; }
    [ -n "$app" ] && { kill "$app" 2>/dev/null || :; wait "$app" 2>/dev/null || :; }
    r kill "$mode" >/dev/null 2>&1 || :
  done
  kill "$server" 2>/dev/null || :; wait "$server" 2>/dev/null || :
done

for mode in alone client; do
  echo "## $mode"
  if diff -u "$dir/ref.$mode.txt" "$dir/ours.$mode.txt"; then cat "$dir/ours.$mode.txt"; else status=1; fi
done
# A client attached does not change what the program hears.
diff -u "$dir/ours.alone.txt" "$dir/ours.client.txt" >/dev/null || { echo "OpenRex answers differently with a client attached" >&2; status=1; }
[ "$status" -eq 0 ] && echo "queries: reference and OpenRex agree"
exit "$status"
