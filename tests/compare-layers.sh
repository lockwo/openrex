#!/bin/sh
# Compare floating layers through the stock CLI against both servers:
# creation, ordering, bounds, minimizing, floating blocks, focus, zoom,
# swaps, moves, closes, events and restoring after a restart.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-layers.XXXXXX)
a= b=
stop() { for pid in "$@"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; }
cleanup() { stop "$a" "$b"; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_BLOCK_ID OPENREX_WINDOW_ID OPENREX_SESSION_ID OPENREX_BLOCK OPENREX_WINDOW OPENREX_SESSION OPENREX_TOKEN OPENREX_URL
# start RESTORE: both servers keep state below $dir, restoring it when
# RESTORE is true.
start() {
  rm -f "$dir/reference" "$dir/candidate" "$dir/ours.log"
  "$rex" server run --listen "unix://$dir/reference" --restore="$1" --state-dir "$dir/ref-state" >>"$dir/ref.log" 2>&1 & a=$!
  "$openrex" server run --listen "unix://$dir/candidate" --http-listen 127.0.0.1:0 --restore="$1" --state-dir "$dir/ours-state" >"$dir/ours.log" 2>&1 & b=$!
  for i in $(seq 1 160); do
    OPENREX_URL=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$dir/ours.log")
    [ -S "$dir/reference" ] && [ -S "$dir/candidate" ] && [ -n "$OPENREX_URL" ] && export OPENREX_URL && return
    kill -0 "$a" && kill -0 "$b" || exit 1; sleep .05
  done
  echo "servers did not start" >&2; exit 1
}
r() { "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@"; }
norm() { sed -E 's/(block|split|window|session|layer|client):[0-9a-f-]{36}/\1:ID/g; s/"revision":[0-9]+/"revision":N/g'; }
rev() { r api call -s L session.view | jq -er .revision; }
# call METHOD JSON prints the result, or the error and exit status, and
# whether the view revision moved.
call() {
  before=$(rev); status=0
  out=$(r api call -s L "$1" "$2" 2>&1) || status=$?
  if [ "$status" = 0 ]; then
    moved=$(echo "$out" | jq -r --argjson b "$before" 'if .revision == null then "-" elif .revision == $b then "same" else "moved" end')
    out=$(echo "$out" | jq -c 'del(.revision) | if .block_ids then .block_ids |= length else . end')
  else moved=-; fi
  echo "$1 $status $moved $out" | norm
}
# Topology by label: focus, both zooms, and each layer's kind, bounds,
# state and split tree with every node's rectangle.
v() {
  r api call -s L session.view | jq -c '([.windows[].layers[].blocks[]|{(.block_id):.label}]|add // {}) as $L
    | def n: if . == null then "-" elif .block_id then "\($L[.block_id])\(.rect)" else (.split|"\(.direction[0:1])\(.ratio)\(.before|n)\(.after|n)") end;
    {active:(.active_window_id as $a|[.windows[]|.window_id==$a]|index(true)),
     w:[.windows[]|{f:$L[.focused_block_id//""], z:($L[.zoomed_block_id//""]//null), tz:($L[.tiled_zoomed_block_id//""]//null),
       layers:[.layers[]|"\(.kind) \(.bounds) \(.state//"normal") \(.layout|n) \([.blocks[].label]|join(","))"]}]}'
}
bid() { r api call -s L session.view | jq -er --arg l "$1" '.windows[].layers[].blocks[]|select(.label==$l).block_id'; }
lid() { r api call -s L session.view | jq -er --arg l "$1" '.windows[].layers[]|select(.blocks[0].label==$l).layer_id'; }
tid() { r api call -s L session.view | jq -er ".windows[${1:-0}].layers[0].layer_id"; }
lbl() { r api call -s L session.set_block_label "{\"block_id\":\"$1\",\"label\":\"$2\"}" >/dev/null; }
cat='"options":{"shell":"none","command":["/bin/cat"]}'
leaf() { echo "{\"block\":{\"flavor\":\"com.superlogical.terminal.shell\",\"label\":\"$1\",$cat}}"; }
layer() { echo "{\"bounds\":$2,\"layout\":$(leaf "$1")${3:+,$3}}"; }
M=layer:00000000-0000-7000-8000-000000000001
exercise() {
  r new L --shell=none -- /bin/cat >/dev/null
  A=$(r api call -s L session.view | jq -er '.windows[0].focused_block_id'); lbl "$A" A
  r run -s L --split=right --label B --shell=none -- /bin/cat >/dev/null
  r api call -s L session.focus_block "{\"block_id\":\"$A\"}" >/dev/null
  r events -s L --json >"$dir/$socket.events" 2>/dev/null & ev=$!
  sleep .2
  # Argument validation, in the reference's order.
  for bounds in '[0.5,0.5,0.6,0.1]' '[0,0,0,0.5]' '[-0.1,0,0.5,0.5]' '[0.1,0.1,0.2]' '[1,2,3,4,5]' '[]' 'null' '"x"' 'true' '{}' \
      '{"x":0.1,"y":0.1,"w":0.2}' '{"x":"a","y":0,"w":0.1,"h":0.1}' '{"x":null,"y":0,"w":0.5,"h":0.5}' '["a",0,0,0]' '[0.1,0.1,0.2,null]' \
      '[0.1,0,0.9000000000000001,1]' '[1,0,0.1,0.1]'; do
    call session.new_layer "{\"bounds\":$bounds,\"layout\":$(leaf X)}"
  done
  call session.new_layer "{\"layout\":$(leaf X)}"
  call session.new_layer '{"bounds":[0,0,1,1]}'
  call session.new_layer '{}'
  call session.new_layer '{"layout":[]}'
  call session.new_layer '{"bounds":[0,0,1,1],"layout":null}'
  call session.new_layer '{"bounds":null,"layout":null}'
  call session.new_layer '{"bounds":[0,0,1,1],"layout":{}}'
  call session.new_layer '{"bounds":[0,0,2,1],"layout":{}}'
  call session.new_layer '{"bounds":[0,0,1,1],"layout":{"block":null}}'
  call session.new_layer '{"bounds":[0,0,1,1],"layout":{"block":{}}}'
  call session.new_layer '{"bounds":[0,0,1,1],"layout":{"block":{"flavor":"bad flavor"}}}'
  call session.new_layer '{"bounds":[0,0,1,1],"layout":{"block":{"flavor":"com.superlogical.terminal.nope"}}}'
  call session.new_layer '{"bounds":[0,0,1,1],"layout":{"block":{"flavor":"com.superlogical.terminal.shell","label":5}}}'
  call session.new_layer '{"bounds":[0,0,1,1],"layout":{"block":{"flavor":"com.superlogical.terminal.shell","label":"a\u0001b"}}}'
  call session.new_layer '{"bounds":[0,0,1,1],"layout":{"block":{"flavor":"com.superlogical.terminal.shell","options":{"command":"x"}}}}'
  call session.new_layer '{"bounds":[0,0,1,1],"layout":{"split":{"direction":"x","before":{},"after":{}}}}'
  call session.new_layer '{"bounds":[0,0,1,1],"layout":{"split":{"direction":"horizontal","ratio":1,"before":{},"after":{}}}}'
  call session.new_layer '{"bounds":[0,0,1,1],"layout":{"split":{"direction":"horizontal","ratio":"a","before":{},"after":{}}}}'
  call session.new_layer '{"bounds":[0,0,1,1],"layout":{"split":{"direction":"horizontal","before":null,"after":{}}}}'
  call session.new_layer "{\"bounds\":[0,0,1,1],\"layout\":{\"split\":{\"before\":$(leaf X)}}}"
  call session.new_layer "{\"bounds\":[0,0,1,1],\"layout\":{\"split\":{\"before\":$(leaf X),\"after\":{\"split\":{\"before\":{\"block\":{\"flavor\":\"com.superlogical.terminal.shell\",\"label\":\"$(printf 'x%.0s' $(seq 1 130))\"}},\"after\":{}}}}}}"
  call session.new_layer "{\"bounds\":[0,0,1,1],\"layout\":{\"split\":{\"before\":{\"block\":{\"flavor\":\"x.y\"}},\"after\":{\"block\":{\"flavor\":\"Bad\"}}}}}"
  call session.new_layer "{\"bounds\":[0,0,1,1],\"layout\":$(leaf X),\"focus\":\"x\"}"
  call session.new_layer "{\"bounds\":[0,0,1,1],\"layout\":$(leaf X),\"focus\":null}"
  call session.new_layer "{\"bounds\":[0,0,1,1],\"layout\":$(leaf X),\"window_id\":\"wx\"}"
  call session.new_layer "{\"bounds\":[0,0,1,1],\"layout\":$(leaf X),\"window_id\":5}"
  call session.new_layer "{\"bounds\":[0,0,1,1],\"layout\":$(leaf X),\"window_id\":\"window:00000000-0000-7000-8000-000000000001\"}"
  call session.new_layer "{\"bounds\":[0,0,1,1],\"layout\":$(leaf X),\"idempotency_key\":5}"
  call session.new_layer "{\"bounds\":[0,0,1,1],\"layout\":$(leaf X),\"idempotency_key\":\"$(printf 'k%.0s' $(seq 1 130))\"}"
  v
  # Layers start in front, with rectangles in window fractions.
  call session.new_layer "$(layer F1 '[0.1,0.1,0.3,0.3]' '"zz":1')"; v
  call session.new_layer "{\"bounds\":{\"x\":0.5,\"y\":0.5,\"w\":0.4,\"h\":0.4},\"layout\":{\"split\":{\"direction\":\"vertical\",\"ratio\":0.3,\"before\":$(leaf F2a),\"after\":{\"split\":{\"before\":$(leaf F2b),\"after\":$(leaf F2c)}}}},\"focus\":true}"; v
  call session.new_layer "$(layer F3 '[0.2,0.5,0.3,0.3]' '"idempotency_key":"k1"')"
  call session.new_layer "$(layer F4 '[0.2,0.5,0.3,0.3]' '"idempotency_key":"k1"')"; v
  F1=$(lid F1) F2=$(lid F2a) F3=$(lid F3) T=$(tid)
  # Ordering.
  call session.raise_layer "{\"layer_id\":\"$F1\"}"; v
  call session.raise_layer "{\"layer_id\":\"$F1\"}"
  call session.raise_layer "{\"layer_id\":\"$F2\",\"relative_layer_id\":\"$F3\"}"; v
  call session.raise_layer "{\"layer_id\":\"$F1\",\"relative_layer_id\":\"$F3\"}"; v
  call session.lower_layer "{\"layer_id\":\"$F1\"}"; v
  call session.lower_layer "{\"layer_id\":\"$F1\"}"
  call session.lower_layer "{\"layer_id\":\"$F3\",\"relative_layer_id\":\"$F1\"}"; v
  call session.raise_layer "{\"layer_id\":\"$F2\",\"relative_layer_id\":null,\"zz\":1}"; v
  for m in raise_layer lower_layer; do
    call session.$m "{\"layer_id\":\"$T\"}"
    call session.$m "{\"layer_id\":\"$F1\",\"relative_layer_id\":\"$T\"}"
    call session.$m "{\"layer_id\":\"$F1\",\"relative_layer_id\":\"$F1\"}"
    call session.$m "{\"layer_id\":\"$M\"}"
    call session.$m "{\"layer_id\":\"$F1\",\"relative_layer_id\":\"$M\"}"
    call session.$m "{\"layer_id\":\"$T\",\"relative_layer_id\":\"$M\"}"
    call session.$m "{\"layer_id\":\"$M\",\"relative_layer_id\":\"$M\"}"
    call session.$m '{}'
    call session.$m '{"layer_id":null}'
    call session.$m '{"layer_id":5}'
    call session.$m '{"layer_id":"block:00000000-0000-7000-8000-000000000001"}'
    call session.$m '{"layer_id":"layer:zz"}'
    call session.$m '{"layer_id":"layer:00000000-0000-0000-0000-000000000000"}'
    call session.$m "{\"layer_id\":\"$F1\",\"relative_layer_id\":\"layer:00000000-0000-0000-0000-000000000000\"}"
  done
  call session.raise_layer "{\"layer_id\":\"layer:$(echo "${F3#layer:}" | tr a-f A-F)\"}"; v
  # Bounds.
  call session.resize_layer "{\"layer_id\":\"$F1\",\"bounds\":[0,0,0.5,0.5]}"; v
  call session.resize_layer "{\"layer_id\":\"$F1\",\"bounds\":{\"x\":0,\"y\":0,\"w\":0.5,\"h\":0.5}}"
  call session.resize_layer "{\"layer_id\":\"$F2\",\"bounds\":[0.4,0.4,0.6,0.6]}"; v
  call session.resize_layer "{\"layer_id\":\"$T\",\"bounds\":[0,0,1,1]}"
  call session.resize_layer "{\"layer_id\":\"$F1\",\"bounds\":[0,0,1.5,0.5]}"
  call session.resize_layer "{\"layer_id\":\"$M\",\"bounds\":[0,0,1.5,0.5]}"
  call session.resize_layer "{\"layer_id\":\"$M\",\"bounds\":[0,0,0.5,0.5]}"
  call session.resize_layer "{\"layer_id\":\"$F1\"}"
  call session.resize_layer '{}'
  call session.resize_layer "{\"layer_id\":\"$F1\",\"bounds\":null}"
  call session.resize_layer '{"layer_id":"x","bounds":[0,0,2,1]}'
  call session.resize_layer '{"layer_id":null,"bounds":[0,0,2,1]}'
  # Minimizing, and focus moving away from and back to layers.
  F2A=$(bid F2a) F2C=$(bid F2c) B1=$(bid F1) B3=$(bid F3) A=$(bid A) B=$(bid B)
  r api call -s L session.focus_block "{\"block_id\":\"$B1\"}" >/dev/null
  r api call -s L session.focus_block "{\"block_id\":\"$F2C\"}" >/dev/null; v
  call session.set_layer_state "{\"layer_id\":\"$F2\",\"state\":\"minimized\"}"; v
  call session.set_layer_state "{\"layer_id\":\"$F2\",\"state\":\"minimized\"}"
  call session.focus_next_pane '{"wrap":true}'; v
  call session.focus_next_pane '{"wrap":true}'; v
  call session.focus_next_pane '{"wrap":true}'; v
  call session.focus_next_pane '{"wrap":true}'; v
  call session.focus_previous_pane '{}'; v
  call session.set_layer_state "{\"layer_id\":\"$F2\",\"state\":\"normal\"}"; v
  call session.set_layer_state "{\"layer_id\":\"$F2\",\"state\":\"normal\",\"focus\":true}"; v
  call session.set_layer_state "{\"layer_id\":\"$F2\",\"state\":\"normal\",\"focus\":true}"
  call session.set_layer_state "{\"layer_id\":\"$T\",\"state\":\"normal\",\"focus\":true}"; v
  call session.set_layer_state "{\"layer_id\":\"$T\",\"state\":\"normal\"}"
  call session.set_layer_state "{\"layer_id\":\"$T\",\"state\":\"minimized\"}"
  call session.set_layer_state "{\"layer_id\":\"$F3\",\"state\":\"minimized\"}"; v
  call session.focus_block "{\"block_id\":\"$B3\"}"; v
  for args in '"state":"max"' '"state":""' '"state":null' '"state":"minimized","focus":true' '"state":"normal","focus":"yes"' '"state":"normal","focus":null'; do
    call session.set_layer_state "{\"layer_id\":\"$F1\",$args}"
  done
  call session.set_layer_state "{\"layer_id\":\"$F1\"}"
  call session.set_layer_state '{}'
  call session.set_layer_state "{\"layer_id\":\"$M\",\"state\":\"bogus\"}"
  call session.set_layer_state "{\"layer_id\":\"$M\",\"state\":\"minimized\",\"focus\":true}"
  call session.set_layer_state "{\"layer_id\":\"$M\",\"state\":\"normal\"}"
  call session.set_layer_state '{"layer_id":5,"state":null}'
  call session.set_layer_state '{"layer_id":"x","state":null}'
  # Directional focus covers every pane on screen.
  for from in A F1 F2c F3; do
    for d in left right up down; do
      r api call -s L session.focus_block "{\"block_id\":\"$(bid $from)\"}" >/dev/null
      r api call -s L session.focus_direction "{\"direction\":\"$d\",\"wrap\":true}" >/dev/null
      echo "$from $d $(r api call -s L session.view | jq -c '. as $v|([.windows[].layers[].blocks[]|{(.block_id):.label}]|add) as $L|$L[$v.windows[0].focused_block_id]')"
    done
  done
  # Zooms: one for the tiled layout, one for the floating layers.
  call session.zoom_block "{\"block_id\":\"$A\"}"; v
  call session.focus_block "{\"block_id\":\"$B1\"}"; v
  call session.zoom_block '{}'; v
  call session.focus_block "{\"block_id\":\"$A\"}"; v
  call session.focus_block "{\"block_id\":\"$F2C\"}"; v
  call session.zoom_block '{"zoom":false}'; v
  call session.new_layer "$(layer G '[0.6,0.1,0.3,0.3]' '"focus":true')"; v
  call session.zoom_block '{}'; v
  call session.new_layer "$(layer H '[0.6,0.6,0.3,0.3]' '"focus":true')"; v
  call session.focus_block "{\"block_id\":\"$B\"}"; v
  # Swaps and moves across layers.
  G=$(bid G) H=$(bid H)
  call session.zoom_block "{\"block_id\":\"$A\"}"; v
  call session.swap_blocks "{\"block_id\":\"$A\",\"other_block_id\":\"$B1\"}"; v
  call session.swap_blocks "{\"block_id\":\"$A\",\"other_block_id\":\"$B1\"}"; v
  call session.zoom_block "{\"block_id\":\"$G\",\"zoom\":true}"; v
  call session.swap_blocks "{\"block_id\":\"$G\",\"other_block_id\":\"$H\"}"; v
  call session.swap_blocks "{\"block_id\":\"$G\",\"other_block_id\":\"$B\"}"; v
  call session.zoom_block "{\"block_id\":\"$A\",\"zoom\":true}"; call session.focus_block "{\"block_id\":\"$H\"}"; v
  call session.swap_blocks "{\"block_id\":\"$A\",\"other_block_id\":\"$G\"}"; v
  call session.move_block "{\"block_id\":\"$A\",\"anchor_block_id\":\"$H\"}"; v
  call session.move_block "{\"block_id\":\"$B3\",\"anchor_block_id\":\"$G\",\"direction\":\"vertical\"}"; v
  call session.zoom_block "{\"block_id\":\"$B1\",\"zoom\":true}"; v
  call session.move_block "{\"block_id\":\"$B1\",\"anchor_block_id\":\"$H\",\"side\":\"before\"}"; v
  call session.move_block "{\"block_id\":\"$B1\",\"anchor_block_id\":\"$G\"}"; v
  # Splits and resizes inside a floating layer.
  call session.resize_pane "{\"before_block_id\":\"$H\",\"after_block_id\":\"$A\",\"direction\":\"horizontal\",\"ratio\":0.25}"; v
  call session.resize_pane "{\"before_block_id\":\"$G\",\"after_block_id\":\"$A\",\"direction\":\"horizontal\",\"ratio\":0.25}"
  call session.new_split "{\"anchor_id\":\"$A\",\"direction\":\"vertical\",\"side\":\"after\",\"layout\":$(leaf N)}"; v
  r run -s L -b "$A" --split=left --label R --shell=none -- /bin/cat >/dev/null; v
  # Floating blocks out of the tiled layout.
  call session.float_block "{\"block_id\":\"$B3\",\"bounds\":[0.05,0.05,0.4,0.4]}"; v
  call session.float_block "{\"block_id\":\"$B3\",\"bounds\":[0.05,0.05,0.4,0.4]}"
  call session.float_block '{"block_id":"block:00000000-0000-7000-8000-000000000001","bounds":[0.1,0.1,0.4,0.4]}'
  call session.float_block '{"block_id":"block:00000000-0000-7000-8000-000000000001","bounds":[0.1,0.1,1.4,0.4]}'
  call session.float_block '{}'
  call session.float_block '{"block_id":null,"bounds":[0,0,1,1]}'
  call session.float_block '{"block_id":"x","bounds":[0,0,2,1]}'
  call session.focus_block "{\"block_id\":\"$G\"}"; call session.zoom_block '{"zoom":true}'; v
  call session.float_block "{\"block_id\":\"$G\",\"bounds\":[0.5,0,0.5,0.5]}"; v
  call session.float_block "{\"block_id\":\"$B1\",\"bounds\":[0,0.5,0.5,0.5]}"; v
  call session.set_layer_state "{\"layer_id\":\"$(tid)\",\"state\":\"normal\",\"focus\":true}"
  # Targets name floating blocks like any other.
  r focus -s L F3; v
  r block inspect -s L G | grep -E '^(label|placement):'
  DB=$(r api call -s L session.new_block '{"flavor":"com.superlogical.terminal.shell"}' | jq -er .block_id)
  call session.float_block "{\"block_id\":\"$DB\",\"bounds\":[0,0,1,1]}"
  r api call -s L session.describe_block "{\"block_id\":\"$G\"}" | jq -c '.block|{label,placement,window:(.window_id!=null)}'
  r api call -s L session.list_blocks | jq -c '[.blocks[]|{label,placement}]|sort_by(.label)'
  r block ls -s L --json | jq -c '[.blocks[]|{label,placement}]|sort_by(.label)'
  # Removing blocks from layers.
  N=$(bid N)
  call session.focus_block "{\"block_id\":\"$H\"}"
  call session.detach_block "{\"block_id\":\"$H\"}"; v
  r block close -s L "$N"; v
  r run -s L -b "$A" --split=right --label E --shell=none -- /bin/sh -c 'read x' >/dev/null
  r api call -s L session.focus_block "{\"block_id\":\"$(bid E)\"}" >/dev/null
  r send -s L -b "$(bid E)" done; r send-key -s L -b "$(bid E)" enter
  for i in $(seq 1 60); do bid E >/dev/null 2>&1 || break; sleep .05; done; v
  F1=$(lid F1) G2=$(lid G)
  call session.close_layer "{\"layer_id\":\"$F1\"}"; v
  call session.close_layer "{\"layer_id\":\"$F1\"}"
  call session.close_layer "{\"layer_id\":\"$(tid)\"}"
  call session.close_layer "{\"layer_id\":\"$M\"}"
  call session.close_layer '{}'
  call session.close_layer '{"layer_id":null}'
  call session.set_layer_state "{\"layer_id\":\"$G2\",\"state\":\"minimized\"}"; v
  call session.set_layer_state "{\"layer_id\":\"$(lid R)\",\"state\":\"minimized\"}"; v
  call session.close_layer "{\"layer_id\":\"$(lid R)\"}"; v
  # A layer in another window, and closing a window's last layer.
  W2=$(r window new -s L --focus=false --shell=none --json -- /bin/cat | jq -er .window_id)
  call session.new_layer "{\"bounds\":[0,0,0.5,0.5],\"layout\":$(leaf W2F),\"window_id\":\"$W2\"}"; v
  call session.raise_layer "{\"layer_id\":\"$(lid W2F)\",\"relative_layer_id\":\"$G2\"}"
  call session.lower_layer "{\"layer_id\":\"$G2\",\"relative_layer_id\":\"$(tid 1)\"}"
  call session.float_block "{\"block_id\":\"$(r api call -s L session.view | jq -er '.windows[1].layers[0].blocks[0].block_id')\",\"bounds\":[0.5,0.5,0.5,0.5]}"; v
  call session.close_layer "{\"layer_id\":\"$(lid W2F)\"}"; v
  call session.close_layer "{\"layer_id\":\"$(r api call -s L session.view | jq -er '.windows[1].layers[1].layer_id')\"}"; v
  r api call session.create '{"label":"E"}' >/dev/null
  r api call -s E session.new_layer "$(layer X '[0,0,1,1]')" 2>&1 | norm || :
  r api call -s E session.new_layer "$(layer X '[0,0,1,1]' '"window_id":"window:00000000-0000-7000-8000-000000000001"')" 2>&1 | norm || :
  r api call -s E session.destroy >/dev/null
  sleep .2; kill "$ev"; wait "$ev" 2>/dev/null || :
}
# Events, with ownership notices and view bumps folded away.
events() {
  grep -v '^$' "$1" | jq -r '.payload.event.type' | grep -Ev '^(client_connected|client_disconnected|block_event|block_owner_changed)$' | uniq
}
start false
for socket in reference candidate; do
  exercise | norm >"$dir/$socket.out" 2>&1 || { echo "exercise failed on $socket" >&2; cat "$dir/$socket.out" >&2; exit 1; }
done
diff "$dir/reference.out" "$dir/candidate.out"
# Restarting keeps layers, their order, bounds and state, and both zooms.
r() { "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@"; }
stop "$a" "$b"; start true
for socket in reference candidate; do
  r api call -s L session.destroy >/dev/null 2>&1 || :
  r new L --shell=none -- /bin/cat >/dev/null
  A=$(r api call -s L session.view | jq -er '.windows[0].focused_block_id'); lbl "$A" A
  r run -s L --split=right --label B --shell=none -- /bin/cat >/dev/null
  r api call -s L session.zoom_block "{\"block_id\":\"$A\"}" >/dev/null
  r api call -s L session.new_layer "{\"bounds\":[0.1,0.2,0.3,0.4],\"layout\":{\"split\":{\"direction\":\"vertical\",\"ratio\":0.3,\"before\":$(leaf P1),\"after\":$(leaf P2)}},\"focus\":true}" >/dev/null
  r api call -s L session.zoom_block '{}' >/dev/null
  r api call -s L session.new_layer "$(layer Q '[0.5,0.5,0.3,0.3]')" >/dev/null
  r api call -s L session.set_layer_state "{\"layer_id\":\"$(lid Q)\",\"state\":\"minimized\"}" >/dev/null
  r api call -s L session.lower_layer "{\"layer_id\":\"$(lid Q)\"}" >/dev/null
  v >"$dir/$socket.saved"
  r api call -s L session.view | jq -c '[.windows[].layers[]|.layer_id]' >"$dir/$socket.ids"
done
stop "$a" "$b"; start true
for socket in reference candidate; do
  v >"$dir/$socket.restored"
  cmp "$dir/$socket.saved" "$dir/$socket.restored"
  r api call -s L session.view | jq -c '[.windows[].layers[]|.layer_id]' | cmp - "$dir/$socket.ids"
done
cmp "$dir/reference.saved" "$dir/candidate.saved"
# OpenRex's own CLI reads floating blocks the same way.
socket=candidate
r block ls -s L --json | jq -c '[.blocks[]|{label,placement}]|sort_by(.label)' >"$dir/stock.ls"
"$openrex" block ls -s L --json | jq -c '[.blocks[]|{label,placement}]|sort_by(.label)' | cmp - "$dir/stock.ls"
"$openrex" focus -s L P2 >/dev/null
[ "$(v | jq -r '.w[0].f')" = P2 ] || { echo "openrex focus did not reach a floating block" >&2; exit 1; }
diff "$dir/reference.events" "$dir/candidate.events" >/dev/null 2>&1 || :
events "$dir/reference.events" >"$dir/reference.types"
[ "$(grep -c block_closed "$dir/reference.types")" -ge 3 ] || { echo "the reference reported too few events" >&2; exit 1; }
events "$dir/candidate.events" >"$dir/candidate.types"
diff "$dir/reference.types" "$dir/candidate.types"
echo 'Floating layers matched Rex through the stock CLI: creation, validation, ordering, bounds, minimizing, focus, both zooms, swaps, moves, splits, floating blocks, closes, events and restoring after a restart.'
