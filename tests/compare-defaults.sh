#!/bin/sh
# Compare what creation commands produce on the reference Rex server and on
# OpenRex: default session, window and block labels, empty renames, and
# closing a terminal when its program exits (--keep-open, quick failures,
# --wait, signals, focus fallback, emptied windows and sessions, events,
# capture and wait after the close). Creation runs through the stock CLI on
# both servers, then through OpenRex's own CLI.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d /tmp/openrex-defaults.XXXXXX)
a= b= ev=
cleanup() { for pid in "$ev" "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_BLOCK_ID OPENREX_WINDOW_ID OPENREX_SESSION_ID OPENREX_BLOCK OPENREX_WINDOW OPENREX_SESSION OPENREX_TOKEN OPENREX_URL
"$rex" server run --listen "unix://$dir/reference" --restore=false --state-dir "$dir/ref-state" >"$dir/ref.log" 2>&1 & a=$!
"$openrex" server run --listen "unix://$dir/candidate" --http-listen 127.0.0.1:0 --restore=false >"$dir/ours.log" 2>&1 & b=$!
for i in $(seq 1 160); do
  OPENREX_URL=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$dir/ours.log")
  [ -n "$OPENREX_URL" ] && [ -S "$dir/reference" ] && [ -S "$dir/candidate" ] && break
  kill -0 "$a" && kill -0 "$b" || exit 1; sleep .05
done
: "${OPENREX_URL:?OpenRex did not start}"; export OPENREX_URL
r() { "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@"; }
# Creation commands, through the client under test.
c() { if [ "$client" = stock ]; then r "$@"; else "$openrex" "$@"; fi; }
call() { r api call -s "$@"; }
# A label that is the end of its own ID, as Rex derives window and renamed
# block labels, compares as "<Kind> <id>". A generated session name compares
# as "<adjective>-<noun>".
labels() {
  call "$1" session.view | jq -c '
    def own($k; $id): if . == "\($k) \($id | split(":")[1] | .[-8:])" then "\($k) <id>" else . end;
    {label: (.label | if test("^[a-z]+-[a-z]+$") then "<adjective>-<noun>" else . end),
     windows: [.windows[]? as $w | {label: ($w.label | own("Window"; $w.window_id)), blocks: [$w.layers[].blocks[] as $b | $b.label | own("Block"; $b.block_id)]}]}'
}
# Placement: labels in layout order, the focused label of each window, and
# the active window's position.
shape() {
  call "$1" session.view | jq -c '([.windows[]?.layers[].blocks[] | {(.block_id): .label}] | add // {}) as $L |
    {keys: keys, active: (.active_window_id as $a | [.windows[]? | .window_id == $a] | index(true)),
     w: [.windows[]? | {f: $L[.focused_block_id], b: [.layers[].blocks[].label]}]}'
}
present() { call "$1" session.list_blocks | jq -r --arg b "$2" 'any(.blocks[]; .block_id == $b)'; }
status() { set +e; "$@" >"$dir/out" 2>"$dir/err"; s=$?; set -e; printf '%s %s\n' "$s" "$(sed -E 's/(session|window|block):[0-9a-f-]{36}/\1:ID/g' "$dir/err" | tr '\n' ' ')"; }
# Wait for a session to have no blocks left, up to 5 seconds.
emptied() { for i in $(seq 1 50); do [ "$(call "$1" session.list_blocks | jq '.blocks | length')" = 0 ] && return; sleep .1; done; }
lbl() { call "$1" session.set_block_label "{\"block_id\":\"$2\",\"label\":\"$3\"}" >/dev/null; }
# Events of one session, in order, without their IDs or timing.
watch() { r events -s "$1" --json >"$dir/events" 2>/dev/null & ev=$!; sleep .3; }
unwatch() {
  sleep .3; kill "$ev" 2>/dev/null || :; wait "$ev" 2>/dev/null || :; ev=
  jq -c 'select(.type == "session_event") | .payload.event | select(.type != "client_connected" and .type != "client_disconnected" and .type != "block_owner_changed" and (.payload.name // "") != "process_changed" and (.payload.name // "") != "program_status_changed" and (.payload.name // "") != "title_changed" and (.payload.name // "") != "ports_changed") |
    [.type, (.payload | del(.block_id, .window_id, .revision) | if .name then {name, payload} else . end)]' "$dir/events"
}

creation() {
  echo "# creation ($client)"
  c new A --shell=none -- /bin/cat >/dev/null
  c new B -- /bin/cat >/dev/null
  c new C >/dev/null
  c run -s A --split=right -- /bin/cat >/dev/null
  c run -s A -- /usr/bin/env >/dev/null
  c window new -s A >/dev/null
  U=$(c new); V=$(c new)
  sleep 1
  for s in A B C "$U" "$V"; do labels "$s"; done
  [ "$(call "$U" session.view | jq -r .label)" != "$(call "$V" session.view | jq -r .label)" ] || { echo "generated session names repeated" >&2; exit 1; }
  # Empty renames restore defaults: a session's generated name, kept even
  # for a session created with a label, and a block's ID-based label.
  before=$(call "$U" session.view | jq -r .label)
  call "$U" session.set_label '{"label":"renamed"}' >/dev/null
  call "$U" session.set_label '{"label":""}' >/dev/null
  [ "$(call "$U" session.view | jq -r .label)" = "$before" ] || { echo "empty rename did not restore $before" >&2; exit 1; }
  call A session.set_label '{"label":"  "}' >/dev/null
  labels A
  A1=$(call "$U" session.view | jq -r '.windows[0].focused_block_id')
  lbl "$U" "$A1" named; lbl "$U" "$A1" ""
  labels "$U"
  for s in $(r api call session.list | jq -r '.sessions[].session_id'); do call "$s" session.destroy >/dev/null; done
}

exits() {
  echo "# exits ($client)"
  # A split exiting after the quick window closes and gives focus back. The
  # waiting client still gets its status; afterwards the block is gone.
  c new S --shell=none -- /bin/cat >/dev/null
  S1=$(call S session.view | jq -r '.windows[0].focused_block_id'); lbl S "$S1" one
  S2=$(c run -s S --split=right --label two --shell=none -- /bin/cat)
  S3=$(c run -s S -b "$S2" --split=below --label three --shell=none -- /bin/sh -c 'read -r x; exit 3')
  r block focus -s S "$S1" >/dev/null; r block focus -s S "$S3" >/dev/null
  shape S
  watch S; sleep .3
  r send -s S -b "$S3" 'go
'
  status r wait -s S "$S3"
  unwatch
  shape S
  status r capture -s S -b "$S3"
  status r wait -s S "$S3"
  # Quick failures stay open so their error stays readable; slow ones and
  # every success close. --wait reports the status either way.
  status c run -s S --wait --shell=none -- /bin/sh -c 'exit 7'
  status c run -s S --wait --shell=none -- /bin/sh -c 'sleep .5; exit 7'
  status c run -s S --wait --shell=none -- /bin/sh -c 'printf done'
  status c run -s S --wait --keep-open --shell=none -- /bin/sh -c 'sleep .5; exit 6'
  status c run -s S --wait --shell=none -- /bin/sh -c 'kill -TERM $$'
  status c run -s S --wait --shell=none -- /bin/sh -c 'sleep .5; kill -TERM $$'
  sleep .5
  shape S
  K=$(call S session.view | jq -r '.windows[-1].focused_block_id')
  call S block.method "{\"block_id\":\"$K\",\"method\":\"process\"}" | jq -c '{last_exit}'
  # Raw exit options, and a direct command Rex starts through login(1).
  for spec in '"login":false,"command":["/usr/bin/true"],"exit":{"on_completion":true}' \
              '"login":false,"command":["/bin/sh","-c","exit 3"],"exit":{"quick_exit_threshold_ms":0}' \
              '"login":false,"command":["/bin/sh","-c","sleep .5; exit 3"],"exit":{"quick_exit_threshold_ms":5000}' \
              '"login":false,"command":["/usr/bin/true"],"exit":{"on_completion":false}' \
              '"command":["/usr/bin/true"]'; do
    id=$(call S session.new_window "{\"focus\":false,\"layout\":{\"block\":{\"flavor\":\"com.superlogical.terminal.shell\",\"options\":{\"shell\":\"none\",$spec}}}}" | jq -r '.block_ids[0]')
    sleep 1.2; echo "$spec present=$(present S "$id")"
  done
  status call S session.new_window '{"layout":{"block":{"flavor":"com.superlogical.terminal.shell","options":{"exit":{"quick_exit_threshold_ms":-1}}}}}'
  call S session.destroy >/dev/null
  # The last block of a session: its window closes, the session stays.
  c new L --shell=none -- /bin/sh -c 'read -r x; exit 0' >/dev/null
  L1=$(call L session.view | jq -r '.windows[0].focused_block_id')
  watch L
  sleep .3; r send -s L -b "$L1" 'go
'
  unwatch
  r ls | awk 'NR > 1 {print $1}'
  shape L
  call L session.view | jq -c 'del(.session_id, .revision)'
  # A new window brings an emptied session back into use.
  c window new -s L --shell=none -- /bin/cat >/dev/null
  shape L
  call L session.destroy >/dev/null
  # A shell that exits normally closes its block.
  c new E >/dev/null; sleep .6
  r send -s E 'exit
'
  emptied E; shape E
  call E session.destroy >/dev/null
}

names() {
  # Every word of Rex's generated names comes from OpenRex's lists.
  for i in $(seq 1 24); do r new >/dev/null; done
  r api call session.list | jq -r '.sessions[].label' | tr '-' '\n' | sort -u | while read -r w; do
    grep -q "\"$w\"" "$here/../internal/server/label.go" || { echo "unknown generated word $w" >&2; exit 1; }
  done
  for s in $(r api call session.list | jq -r '.sessions[].session_id'); do call "$s" session.destroy >/dev/null; done
}

socket=reference; client=stock; { creation; exits; } >"$dir/baseline"; names
socket=candidate; client=stock; { creation; exits; } >"$dir/interop"
diff "$dir/baseline" "$dir/interop"
client=openrex; { creation; exits; } | sed 's/(openrex)/(stock)/' >"$dir/native"
diff "$dir/baseline" "$dir/native"
echo 'Default labels, empty renames and close-on-exit matched Rex for the stock CLI and OpenRex CLI: quick failures, --keep-open, --wait, signals, focus fallback, emptied windows and sessions, events, and capture/wait after close.'
