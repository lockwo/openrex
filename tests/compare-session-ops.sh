#!/bin/sh
# Compare session.move, session.help, target.complete, server.stop and
# focus_history.reverse between the reference server and OpenRex, driven by
# the stock Rex CLI against both.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-session-ops.XXXXXX)
a= b=
cleanup() { for pid in "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_BLOCK_ID OPENREX_WINDOW_ID OPENREX_SESSION_ID OPENREX_BLOCK OPENREX_WINDOW OPENREX_SESSION OPENREX_TOKEN OPENREX_URL
r() { "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@"; }
start() {
  socket=$1
  if [ "$socket" = reference ]; then
    "$rex" server run --listen "unix://$dir/reference" --restore=false --state-dir "$dir/ref-state" >"$dir/ref.log" 2>&1 & a=$!
    for i in $(seq 1 100); do [ -S "$dir/reference" ] && r server status >/dev/null 2>&1 && break; kill -0 "$a" || exit 1; sleep .05; done
  else
    "$openrex" server run --listen "unix://$dir/candidate" --http-listen 127.0.0.1:0 --restore=false >"$dir/ours.log" 2>&1 & b=$!
    for i in $(seq 1 100); do
      OPENREX_URL=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$dir/ours.log")
      [ -n "$OPENREX_URL" ] && [ -S "$dir/candidate" ] && r server status >/dev/null 2>&1 && break
      kill -0 "$b" || exit 1; sleep .05
    done
    : "${OPENREX_URL:?OpenRex did not start}"
  fi
}
sid() { r ls --json | jq -r --arg l "$1" '.sessions[]|select(.label==$l).session_id'; }
# The two servers use different UUID versions: keep the kind prefix only.
short() { sed -E 's/(session|window|block|client):[0-9a-fA-F-]+/\1:ID/g; s/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/ID/g'; }
# Normalize session.help: only methods both servers implement can be compared,
# so keep the session-answered subset OpenRex offers, the reference order, and
# the top-level shape.
keep='["block.method","session.close_window","session.describe_block","session.detach_block","session.focus_block","session.focus_direction","session.focus_next_pane","session.focus_next_window","session.focus_previous_pane","session.focus_previous_window","session.focus_window","session.help","session.list_blocks","session.list_clients","session.move_block","session.move_window","session.new_block","session.new_split","session.new_window","session.resize_pane","session.set_block_label","session.set_label","session.set_window_label","session.swap_blocks","session.view","session.zoom_block"]'
helpnorm() {
  jq -cS --argjson keep "$keep" '{methods:[.methods[]|select(.name as $n|$keep|index($n))|{name,invoke}]|sort_by(.name), block_types:[.block_types[]|select(.creator=="com.superlogical.terminal")|{creator,flavors,names:[.methods[].name|select(. as $n|["blob_read","clipboard_read","format","process","pwd","resize","size","title","write"]|index($n))]|sort}], http:(.http|with_entries(select(.value != "")))}'
}
# Short IDs are random across servers: compare their count and order only.
compnorm() {
  jq -c '[.completions[]|[(if .form=="id" then "HEX" else .value end),.form,.target.kind,.target.label,(.target.ordinal//null),(.target.where//null)]]' | short
}
exercise() {
  r new Work --shell=none -- /bin/cat >/dev/null
  r new Build --shell=none -- /bin/cat >/dev/null
  r new Logs --shell=none -- /bin/cat >/dev/null
  r session move Logs --before Work; echo "move: $?"
  r api call target.complete '{"kinds":["session"],"prefix":""}' | jq -c '[.completions[]|select(.form!="id")|[.value,.form,.target.kind,.target.label]]' | short
  r session move Logs --after Build; echo "move2: $?"
  r ls --json | jq -c '[.sessions[].label]'
  r session move Logs --index 1; echo "move3: $?"
  r ls --json | jq -c '[.sessions[].label]'
  r session move Logs --index 99; echo "move4: $?"
  r ls --json | jq -c '[.sessions[].label]'
  r session move Logs --before Logs 2>&1 | sed 's/"[^"]*" failed: //' | head -1
  r session move Nope --before Work 2>&1 | head -1
  r session move Logs 2>&1 | head -1
  sidW=$(sid Work)
  r api call -s Work session.move "{\"session_id\":\"$sidW\"}" | short; echo "move-end: $?"
  r ls --json | jq -c '[.sessions[].label]'
  r api call -s Work session.help | helpnorm
  r api call target.complete '{"kinds":["window","block"],"prefix":"s"}' | compnorm
  r api call target.complete '{"kinds":["window"],"prefix":"1"}' | jq -c '[.completions[]|select(.form!="id")|[.value,.form,.target.kind,.target.ordinal,(.target.where//null)]]' | short
  r api call target.complete '{"kinds":["client","session"],"prefix":""}' 2>&1 | sed 's/"[^"]*" failed: //' | head -1
  r api call target.complete '{"kinds":["window"],"prefix":"a\tb"}' 2>&1 | sed 's/"[^"]*" failed: //' | head -1
  r api call target.complete '{"kinds":["block"],"prefix":"","scope":{"session":"e"}}'
  # Focus history: create a split, focus through three blocks, step back.
  base=$(r window ls --json -s Work | jq -er '.windows[0].focused_block_id')
  other=$(r run -s Work --split=right --shell=none -- /bin/cat)
  b3=$(r window new Extra -s Work --shell=none -- /bin/cat >/dev/null; r window ls --json -s Work | jq -r '[.windows[]|select(.label=="Extra")][0].focused_block_id')
  r block focus "$base"; r block focus "$other"; r block focus "$b3"
  r api call focus_history.reverse | jq -c '{reversed,cursor,b:.block_id}' | short
  cur=$(r api call focus_history.reverse | jq -r .cursor)
  r api call focus_history.reverse "{\"cursor\":$cur}" | jq -c '{reversed,cursor,b:.block_id}' | short
  r api call focus_history.reverse '{"cursor":1}'
  r api call focus_history.reverse "{\"not_window_id\":\"$(r window ls -q -s Work | head -1)\"}" | jq -c '{reversed,b:.block_id}' | short
  r api call focus_history.reverse '{"session_id":"session:00000000-0000-0000-0000-000000000001"}' 2>&1 | sed 's/"[^"]*" failed: //' | head -1
  # Focus must have moved to the reversed block.
  r window ls --json -s Work | jq -c '.active_window_id as $a|[.windows[]|select(.window_id==$a)|{window:.label}]'
  r server stop --if-idle >"$dir/stop.out" 2>&1 && echo "if-idle-busy: 0" || echo "if-idle-busy: $?"
  head -1 "$dir/stop.out"
  r api call server.stop '{"if_idle":true}' 2>&1 | sed 's/"[^"]*" failed: //' | head -1
  r kill Work Build Logs >/dev/null
  # The CLIs above leave as each server notices their connections close,
  # and until then both servers count them as other client connections:
  # wait until only the asking CLI is listed, 5 s at most.
  for i in $(seq 1 100); do [ "$(r api call client.list | jq '.clients|length')" -le 1 ] && break; sleep .05; done
  r server stop --if-idle >"$dir/stop.out" 2>&1 && echo "if-idle-idle: 0" || echo "if-idle-idle: $?"
  head -1 "$dir/stop.out"
  sleep 1
  if [ "$socket" = reference ]; then kill -0 "$a" 2>/dev/null && echo "still running" || echo "stopped"; else kill -0 "$b" 2>/dev/null && echo "still running" || echo "stopped"; fi
}
# The exercise ends with server stop --if-idle on an idle server: give it 5 s
# to exit, then fail with its log instead of waiting forever.
reap() {
  for i in $(seq 1 100); do kill -0 "$1" 2>/dev/null || { wait "$1" 2>/dev/null || :; return; }; sleep .05; done
  echo "server $1 still running 5s after server stop --if-idle" >&2; tail -20 "$2" >&2; cat "$3" >&2; exit 1
}
start reference; exercise >"$dir/baseline" 2>&1 || { cat "$dir/baseline"; exit 1; }
reap "$a" "$dir/ref.log" "$dir/baseline"; a=
start candidate; exercise >"$dir/interop" 2>&1 || { cat "$dir/interop"; exit 1; }
reap "$b" "$dir/ours.log" "$dir/interop"; b=
diff "$dir/baseline" "$dir/interop" || { echo '--- reference ---'; cat "$dir/baseline"; echo '--- openrex ---'; cat "$dir/interop"; exit 1; }
echo 'Session operations matched Rex: session.move order, events and errors, session.help shape, target.complete kinds/scope/order, focus_history.reverse stepping, and server.stop --if-idle refusal and shutdown.'
