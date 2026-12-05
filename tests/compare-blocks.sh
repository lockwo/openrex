#!/bin/sh
# Compare zoom/swap/move/detach/new/list behavior of the stock CLI against
# both servers, then exercise OpenRex's own CLI. Last, the terminal block's
# methods and actions, files dropped on a terminal, and the onboarding block,
# through the stock CLI against both servers.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-blocks.XXXXXX)
app="$dir/rexapp"
(cd "$(dirname "$0")/.." && go build -o "$app" ./tests/rexapp)
a= b=
cleanup() { for pid in "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_BLOCK_ID OPENREX_WINDOW_ID OPENREX_SESSION_ID OPENREX_BLOCK OPENREX_WINDOW OPENREX_SESSION OPENREX_TOKEN OPENREX_URL
"$rex" server run --listen "unix://$dir/reference" --restore=false --state-dir "$dir/ref-state" >"$dir/ref.log" 2>&1 & a=$!
"$openrex" server run --listen "unix://$dir/candidate" --http-listen 127.0.0.1:0 --restore=false --state-dir "$dir/our-state" >"$dir/ours.log" 2>&1 & b=$!
for i in $(seq 1 160); do
  OPENREX_URL=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$dir/ours.log")
  [ -n "$OPENREX_URL" ] && [ -S "$dir/reference" ] && [ -S "$dir/candidate" ] && break
  kill -0 "$a" && kill -0 "$b" || exit 1; sleep .05
done
: "${OPENREX_URL:?OpenRex did not start}"; export OPENREX_URL
r() { "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@"; }
nav() { if [ "$client" = stock ]; then r "$@"; else "$openrex" "$@"; fi; }
# Compare observable topology: labels, focus, zoom and split structure. IDs,
# default labels and absolute revisions differ between servers.
v() { r api call -s ${1:-W} session.view | jq -c '([.windows[].layers[].blocks[]|{(.block_id):.label}]|add // {}) as $L | def n: if .block_id then $L[.block_id] else (.split|"\(.direction[0:1])\(.ratio)(\(.before|n),\(.after|n))") end; {active:(.active_window_id as $a|[.windows[]|.window_id==$a]|index(true)), w:[.windows[]|{f:$L[.focused_block_id//""], z:($L[.zoomed_block_id//""]//null), layers:[.layers[]|"\(.kind):"+(.layout|n)]}]}'; }
lbl() { r api call -s ${3:-W} session.set_block_label "{\"block_id\":\"$1\",\"label\":\"$2\"}" >/dev/null; }
bid() { r api call -s ${2:-W} session.view | jq -er --arg l "$1" '.windows[].layers[].blocks[]|select(.label==$l).block_id'; }
bls() { r api call -s ${1:-W} session.list_blocks | jq -c '[.blocks[]|{label,placement}]|sort_by(.label)'; }
expect_code() { expected=$1; shift; status=0; "$@" >"$dir/out" 2>"$dir/err" || status=$?; [ "$status" = "$expected" ] || { echo "Unexpected exit for $1 $2: $status, expected $expected" >&2; return 1; }; }
norm() { sed -E 's/"revision":[0-9]+/"revision":N/g; s/(block|split|window|session|layer):[0-9a-f-]{36}/\1:ID/g'; }
exercise() {
  r new W --shell=none -- /bin/cat >/dev/null
  A=$(r api call -s W session.view | jq -er '.windows[0].focused_block_id'); lbl $A A
  B=$(r run -s W --split=right --label B --shell=none -- /bin/cat)
  C=$(r run -s W -b "$B" --split=below --label C --shell=none -- /bin/cat)
  r window new Two -s W --shell=none -- /bin/cat >/dev/null
  D=$(bid shell); lbl $D D
  nav block focus $A; v W
  nav zoom $B; v W
  nav zoom $B; v W
  nav zoom --on $C; v W
  nav zoom --off $C; v W
  nav zoom $C --on; nav zoom $C --on; v W
  nav block focus $B; v W
  expect_code 3 nav zoom block:00000000-0000-7000-8000-000000000000
  expect_code 2 nav zoom "$A" "$C"
  # Swaps.
  r block focus $D >/dev/null; v W
  r swap $B $C; v W
  r swap $C $D; v W
  r swap $B $A; v W
  expect_code 1 r swap $A $A
  expect_code 3 r swap $A block:00000000-0000-7000-8000-000000000000
  # Detach and list.
  r api call -s W session.detach_block "{\"block_id\":\"$B\"}"; v W; bls W
  r api call -s W session.detach_block "{\"block_id\":\"$B\"}"; v W
  # A detached block keeps running and answers calls.
  r capture -b "$D" --trim >/dev/null
  r api call -s W session.describe_block "{\"block_id\":\"$D\"}" | jq -ce '.block.placement == "placed"' >/dev/null
  # Place it back and move blocks around.
  r api call -s W session.move_block "{\"block_id\":\"$B\",\"anchor_block_id\":\"$D\"}"; v W
  r api call -s W session.move_block "{\"block_id\":\"$B\",\"anchor_block_id\":\"$D\",\"direction\":\"vertical\",\"side\":\"before\",\"ratio\":0.25}"; v W
  nav block move $A right $D; v W
  nav block move $A below $B; v W
  expect_code 1 r api call -s W session.move_block "{\"block_id\":\"$A\",\"anchor_block_id\":\"$A\"}"
  expect_code 1 r api call -s W session.move_block "{\"block_id\":\"$A\",\"anchor_block_id\":\"$B\",\"side\":\"left\"}"
  expect_code 3 r api call -s W session.move_block "{\"block_id\":\"block:00000000-0000-7000-8000-000000000000\",\"anchor_block_id\":\"$A\"}"
  expect_code 3 r api call -s W session.move_block "{\"block_id\":\"$A\",\"anchor_block_id\":\"block:00000000-0000-7000-8000-000000000000\"}"
  # new_block: detached creation, listing, idempotency, placement.
  r api call -s W session.new_block '{"flavor":"com.superlogical.terminal.shell","label":"nb","options":{"shell":"none","command":["/bin/cat"]}}'; v W; bls W
  expect_code 3 r api call -s W session.new_block '{"flavor":"com.superlogical.terminal.nope"}'
  expect_code 1 r api call -s W session.new_block '{"flavor":"bad flavor!"}'
  N1=$(r api call -s W session.new_block "{\"flavor\":\"com.superlogical.terminal.shell\",\"label\":\"n1\",\"idempotency_key\":\"k1-$client\"}" | jq -er .block_id)
  N2=$(r api call -s W session.new_block "{\"flavor\":\"com.superlogical.terminal.shell\",\"label\":\"n2\",\"idempotency_key\":\"k1-$client\"}" | jq -er .block_id)
  [ "$N1" = "$N2" ] || { echo "idempotency replay created a second block" >&2; exit 1; }
  NB=$(r api call -s W session.list_blocks | jq -er '.blocks[]|select(.label=="nb").block_id')
  r api call -s W session.move_block "{\"block_id\":\"$NB\",\"anchor_block_id\":\"$A\"}"; v W; bls W
  r api call -s W session.detach_block "{\"block_id\":\"$NB\"}" >/dev/null
  # Closing a detached block leaves the revision alone.
  before=$(r api call -s W session.view | jq -er .revision)
  r api call -s W block.close "{\"block_id\":\"$NB\"}" >/dev/null
  after=$(r api call -s W session.view | jq -er .revision)
  [ "$before" = "$after" ] || { echo "detached close changed revision" >&2; exit 1; }
  bls W
  # Moving the last block of a window closes it; the detached block keeps the session alive.
  r api call -s W session.detach_block "{\"block_id\":\"$A\"}" >/dev/null
  r api call -s W session.detach_block "{\"block_id\":\"$C\"}" >/dev/null
  r api call -s W session.detach_block "{\"block_id\":\"$B\"}" >/dev/null
  W2=$(r api call -s W session.view | jq -er '.windows[0].window_id')
  r api call -s W session.close_window "{\"window_id\":\"$W2\"}" >/dev/null
  bls W
  r api call -s W session.destroy >/dev/null
}
# creation checks how each server starts a terminal's command and shell:
# any shell runs a command through itself, a bare program name must be on
# the terminal's PATH, and option errors are the creator's. Errors name
# the server's own binary directory first on the PATH, normalized to SELF.
creation() {
  : >"$dir/calls"
  for o in \
    '{"shell":"/bin/fish","command":["/bin/echo","x"]}' \
    '{"shell":"/bin/fish"}' \
    '{"shell":"/bin/fish","login":false}' \
    '{"shell":"/usr/bin/false","command":["/bin/echo","x"]}' \
    '{"shell":"fishy","command":["/bin/echo","x"]}' \
    '{"shell":"none"}' \
    '{"shell":"none","login":false}' \
    '{"shell":"none","interactive":true}' \
    '{"shell":"none","command":["/nonexistent"]}' \
    '{"shell":"none","command":["/nonexistent"],"login":false}' \
    '{"shell":"none","command":["./rel"],"login":false}' \
    '{"shell":"none","command":[""]}' \
    '{"interactive":true}' \
    ; do
    lay="{\"block\":{\"flavor\":\"com.superlogical.terminal.shell\",\"options\":$o}}"
    printf 'create: '; status=0; r api call session.create "{\"initial_windows\":[{\"layout\":$lay}]}" 2>&1 || status=$?
    printf 'window: '; status=0; r api call session.new_window "{\"session_id\":\"$S\",\"layout\":$lay}" 2>&1 || status=$?
    printf 'split: '; status=0; r api call session.new_split "{\"session_id\":\"$S\",\"direction\":\"horizontal\",\"side\":\"after\",\"layout\":$lay}" 2>&1 || status=$?
    printf 'layer: '; status=0; r api call session.new_layer "{\"session_id\":\"$S\",\"bounds\":[0.1,0.1,0.5,0.5],\"layout\":$lay}" 2>&1 || status=$?
    printf 'block: '; status=0; r api call session.new_block "{\"session_id\":\"$S\",\"flavor\":\"com.superlogical.terminal.shell\",\"options\":$o}" 2>&1 || status=$?
  done
  r ls | wc -l
  # The blocks that started run their command through the shell, fail in
  # it, or start and close as their options say.
  for s in $(r api call session.list | jq -r '.sessions[].session_id'); do
    r block ls -s "$s" --json | jq -r '.blocks[].block_id' | while read -r b; do
      r block call -b "$b" process 2>/dev/null | jq -c '[.last_exit, .child.name]' | tr -d '\n'; printf ' '
      r capture -b "$b" 2>/dev/null | grep -v '^ *$' | sed 's/^Last login:.*/LL/' | tr '\n' '|'; echo
    done
  done
  # Split argument checks come before the creator; the session before both.
  for a in \
    '"direction":"horizontal"' \
    '"side":"after"' \
    '"direction":"diag","side":"middle"' \
    '"direction":"horizontal","side":"after"' \
    ; do status=0; r api call session.new_split "{\"session_id\":\"$S\",$a,\"layout\":$L}" 2>&1 || status=$?; done
  status=0; r api call session.new_split "{\"session_id\":\"session:01a24f93-0000-7000-8000-000000000000\",\"direction\":\"horizontal\",\"side\":\"after\",\"layout\":$L}" 2>&1 || status=$?
  status=0; r api call session.new_split "{\"direction\":\"horizontal\",\"side\":\"after\",\"layout\":$L}" 2>&1 || status=$?
  status=0; r api call session.new_window "{\"session_id\":\"session:01a24f93-0000-7000-8000-000000000000\",\"layout\":$L}" 2>&1 || status=$?
  # How each server starts a command through a shell, and a shell itself.
  sleep 1; cat "$dir/calls"
  pkill -f "$dir/fakesh" 2>/dev/null || :
}
mkfakesh() {
  cat >"$dir/fakesh" <<EOF
#!/bin/sh
{ printf '%s' "[\$0]"; for a in "\$@"; do printf ' [%s]' "\$a"; done; echo; } >>$dir/calls
case "\$*" in *rex-*shell*) echo "rex-shell f= z= b= k= y="; exit 0 ;; esac
exec /bin/sleep 300
EOF
  chmod +x "$dir/fakesh"
  S=$(r api call session.create '{"initial_windows":[{"layout":{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","command":["/bin/sleep","1000"]}}}}]}' | jq -r .session_id)
  L='{"block":{"flavor":"com.superlogical.terminal.shell","options":{"interactive":true}}}'
  for o in \
    "{\"shell\":\"$dir/fakesh\",\"command\":[\"/bin/echo\",\"x\"]}" \
    "{\"shell\":\"$dir/fakesh\",\"command\":[\"/bin/echo\",\"x\"],\"interactive\":true}" \
    "{\"shell\":\"$dir/fakesh\",\"command\":[\"/bin/echo\",\"x\"],\"interactive\":true,\"login\":false}" \
    "{\"shell\":\"$dir/fakesh\",\"login\":false}" \
    "{\"shell\":\"$dir/fakesh\",\"login\":true}" \
    ; do r api call session.create "{\"initial_windows\":[{\"layout\":{\"block\":{\"flavor\":\"com.superlogical.terminal.shell\",\"options\":$o}}}]}" 2>&1 | grep -i error || :; done
}
# wait_for waits until the screen of session T shows text.
wait_for() { for i in $(seq 1 100); do r capture -s T --trim 2>/dev/null | grep -q "$1" && return 0; sleep .05; done; echo "no $1 on screen" >&2; r capture -s T --trim >&2; return 1; }
type_line() { r send -s T "$1" >/dev/null; r send-key -s T enter >/dev/null; }
call() { status=0; r block call -s T "$@" >"$dir/out" 2>"$dir/err" || status=$?; printf '[%s] ' "$status"; cat "$dir/out" "$dir/err" | sed -E 's/stream response "[^"]*" failed: //'; echo; }
terminal_methods() {
  r actions | grep superlogical
  r api call help.all | jq -c '[.block_types[]|{creator,flavors,methods:[.methods[]|{name,invoke,actions,validation_notes}]}]'
  r new T --shell=none -- /bin/sh >/dev/null
  r block inspect -s T --json | jq -c '.api.methods|keys'
  type_line 'PS1="% "; cat'; sleep .3
  call input_mode; call input_mode '{"ignored":1}'
  r send-key -s T ctrl+c >/dev/null; sleep .2
  type_line 'stty raw -echo; sleep 0.3; stty sane'; sleep .1
  call input_mode
  sleep .5
  # Modes, program status, and what clear and reset leave.
  type_line "printf '\033[?2004h\033[4h\033]7501;state=working:app=build:progress=40\007\033]7501;id=build/test;state=blocked;kind=question:title=T\007\033]7501;id=build/test:state=blocked:kind=question:title=Tests\007\033]0;titled\007'"
  type_line 'seq 1 30; echo done'; wait_for done
  r block call -s T modes | jq -c '.screen, [.modes[]|select(.set != (.default // false))|.name]'
  call program_status | sed -E 's/"updated_at":"[^"]*"/"updated_at":T/g; s/"pid":[0-9]+/"pid":P/g'
  call program_resume_records
  call clear; r capture -s T --trim
  type_line 'echo after'; wait_for after; r capture -s T --trim
  call reset '{"ignored":true}'; r capture -s T --trim | od -c | head -3
  call title
  r block call -s T modes | jq -c '[.modes[]|select(.set != (.default // false))|.name]'
  type_line "printf '\033[?1049h'; echo alt; sleep 1; printf '\033[?1049l'"; wait_for alt
  r block call -s T modes | jq -c .screen; call clear; r capture -s T --trim | tail -1; sleep 1
  # Themes.
  for t in '{}' '{"foreground":"#d6deeb","background":"011627","cursor":"#80a4c2","palette":["1=#ef5350","255=000000"],"scheme":"dark"}' '{"foreground":"red"}' '{"background":"#12345"}' '{"palette":["256=#000000"]}' '{"palette":["1=#zzzzzz"]}' '{"palette":["x"]}' '{"scheme":"blue"}' '{"scheme":"light","x":1}'; do call set_theme "$t"; done
  # Directories, as a program in the terminal would name them.
  # Each server sees the same fresh tree, at the same path.
  rm -rf "$dir/ls"; mkdir -p "$dir/ls/sub" "$dir/ls/Second"; : >"$dir/ls/file"; ln -s sub "$dir/ls/to-sub"; ln -s file "$dir/ls/to-file"; ln -s gone "$dir/ls/broken"
  type_line "cd $dir/ls"; sleep .3
  sorted() { jq -c '.entries |= sort_by(.name)' "$dir/out" 2>/dev/null | sed "s#$dir/ls#LS#g; s#$dir#DIR#g" || cat "$dir/err"; }
  for a in '{}' '{"files":true}' '{"prefix":"S"}' '{"path":"sub"}' '{"path":"~/ls"}' '{"path":"missing"}' '{"path":"file"}' '{"path":"file/x"}' '{"path":"'"$dir"'/ls/../ls/","files":true,"limit":0}'; do
    status=0; r block call -s T list_dir "$a" >"$dir/out" 2>"$dir/err" || status=$?; printf '[%s] ' "$status"; sorted
  done
  r block call -s T list_dir '{"files":true,"limit":2}' | jq -c '[(.entries|length), .truncated]'
  call list_dir '{"path":5}' | sed 's/ListDirReq\.//; s/Go struct field \.\?//'
  # A program listening on a port.
  port=$(( 40000 + $$ % 20000 ))
  printf 'rex.on("block_event", function(ctx, ev) if ev.name == "ports_changed" then print(ev.name, #ev.payload.ports) end end)\n' >"$dir/ports.lua"
  r do "$dir/ports.lua" --all --for 4s >"$dir/ports" 2>&1 & watcher=$!
  sleep .5; type_line "nc -l 127.0.0.1 $port"; sleep 1.5
  r block call -s T ports | jq -c '.status, [.ports[]|{port,address,protocol,pid:(.pid|type)}], [.processes[]|{name,argv0,invoked_path,cwd,user:(.user|type),path:(.path|type)}]' | sed "s/$port/PORT/; s#$dir#DIR#g"
  r send-key -s T ctrl+c >/dev/null; sleep .3
  r block call -s T ports | jq -c '.ports'
  wait $watcher || :; grep ports_changed "$dir/ports"
  # Files dropped on the terminal: their paths are typed, quoted, as one paste.
  type_line "stty -icanon -echo; cat > $dir/typed"; sleep .3
  "$app" -socket "$dir/$socket" -upload "one.txt=hello"
  "$app" -socket "$dir/$socket" -upload "a b.txt=xx,q'x.txt=yy,e.txt="
  sleep .5; r send-key -s T ctrl+c >/dev/null; sleep .3; type_line 'stty sane'
  sed -E 's#[^ ]*/uploads/[0-9]+-[0-9a-f]{16}/[0-9a-f-]{36}/[0-9a-f-]{36}/#UP/#g' "$dir/typed" | od -c | sed 's/^[0-7]* *//'
  for a in '{}' '{"ref":"upload:x","name":"a","size":1}' '{"ref":"upload:0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5c","name":"a.txt","size":-1}' '{"ref":"upload:0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5e","name":"b","size":1,"batch":"x"}' '{"ref":"upload:0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5f","name":"b","size":1,"batch":"x","count":2,"index":2}'; do call upload_begin "$a"; done
  # Block events for what programs report, and the color scheme answer.
  printf 'rex.on("block_event", function(ctx, ev) print(ev.name, rex.json.encode(ev.payload)) end)\n' >"$dir/events.lua"
  r do "$dir/events.lua" --all --for 3s >"$dir/events" 2>&1 & watcher=$!
  sleep 1; type_line "printf '\\033]7501;state=working:app=a\\007\\033]7501;id=x/y:state=done\\007\\033]7501;id=x:state=clear\\007\\033]133;A\\007'"
  r block call -s T resize '{"columns":100,"rows":30}' >/dev/null; r block call -s T resize '{"columns":100,"rows":30}' >/dev/null
  # The shell is left in the foreground while the reports are read: from a
  # program forked right after them, Rex names the shell or the program
  # by how far it has got to exec, run to run.
  type_line "printf '\\007\\033]9;hello\\007\\033]777;notify;T;B\\007\\033]9;4;1;40\\007\\033]9;4;1;50\\007\\033]9;4;1;60\\007\\033]7;file:///tmp\\007'"; sleep .3; type_line 'sleep 0.5'
  wait $watcher || :; grep -E '^(bell|desktop_notification|progress_report|pwd_changed|program_status_changed|program_status_removed|size_changed)' "$dir/events" | sed -E 's/"pid":[0-9]+/"pid":P/g; s/"updated_at":"[^"]*"/"updated_at":T/g; s/"(owner|principal)":("client:[^"]*"|\{[^}]*\})/"\1":X/g'
  grep '^process_changed' "$dir/events" | cut -f2 | jq -c '[.foreground.name, (.ancestors // [] | map(.name))]' | uniq
  r block call -s T pwd | sed -E 's/"pid":[0-9]+/"pid":P/'; echo
  r block call -s T process | jq -c '{last_exit, child: .child.name, foreground: .foreground.name, ancestors: (.ancestors // [] | map(.name)), home: (.home | type)}'
  # A wrapper such as cargo or sudo: the program it runs is the foreground.
  cp "$app" "$dir/bin/cargo"; cp "$app" "$dir/bin/sudo"
  type_line 'cargo -wrap sudo -wrap sleep 2'; sleep .8
  r block call -s T process | jq -c '{foreground: .foreground.name, ancestors: (.ancestors // [] | map(.name))}'
  sleep 1.6
  # The mouse, as Rex.app sends it: dragging selects text, a click on a
  # link reports it, and a program that asked for mouse reports gets them
  # unless shift is held.
  S=$(r api call -s T session.view | jq -er .session_id); B=$(r api call -s T session.view | jq -er '.windows[0].focused_block_id')
  mouse() { printf 'block.event {"session_id":"%s","block_id":"%s","event":{"type":"mouse","payload":%s}}\n' "$S" "$B" "$1"; }
  press() { mouse "{\"action\":\"press\",\"button\":\"left\",\"x\":$1,\"y\":$2,\"buttons\":{\"left\":true}${3:-}}"; }
  drag() { mouse "{\"action\":\"motion\",\"x\":$1,\"y\":$2,\"buttons\":{\"left\":true}${3:-}}"; }
  release() { mouse "{\"action\":\"release\",\"button\":\"left\",\"x\":$1,\"y\":$2${3:-}}"; }
  app_mouse() { "$app" -socket "$dir/$socket" -own "$S" -requests | sed -n 's/^event //p' | jq -c '.payload.event.payload | select(.name == "selection_copied" or .name == "url_clicked") | [.name, .payload]'; }
  # The typed line holds "tail" too: wait for the printed link line, so the
  # first click lands on the link on both servers.
  type_line "clear; printf 'hello world\\n\\033]8;;https://example.com/x\\033\\\\link\\033]8;;\\033\\\\ tail\\n'"; wait_for 'link tail'
  {
    press 0 1; release 0 1; echo 'sleep 600ms'
    press 0 0; drag 4 0; release 4 0; echo 'sleep 600ms'
    press 3 1; drag 1 0; release 1 0; echo 'sleep 600ms'
    mouse '{"action":"press","button":"right","x":0,"y":1,"buttons":{"right":true}}'; mouse '{"action":"motion","x":0,"y":1}'
    release 0 1; echo 'sleep 600ms'
    press 1 1; release 1 1; press 1 1; release 1 1; press 1 1; release 1 1; echo 'sleep 600ms'
    press 8 0; release 8 0; press 8 0; release 8 0; echo 'sleep 600ms'
    press 30 4; drag 35 5; release 35 5; echo 'sleep 600ms'
    press 4 0 ',"pixel":{"x":36,"y":5}'; drag 7 0 ',"pixel":{"x":57,"y":5}'; release 7 0 ',"pixel":{"x":57,"y":5}'; echo 'sleep 600ms'
    press 0 0; drag 30 5; release 30 5; echo 'sleep 600ms'
  } | app_mouse
  type_line "clear; printf '\\033[?1000h\\033[?1006h'; stty raw -echo min 0 time 20; dd bs=1 count=500 2>/dev/null | od -c > $dir/mouse; stty sane"; sleep .5
  {
    press 2 0; drag 4 0; release 4 0; mouse '{"action":"motion","x":5,"y":0}'
    mouse '{"action":"press","button":"right","x":1,"y":1,"mods":"ctrl","buttons":{"right":true}}'; mouse '{"action":"release","button":"right","x":1,"y":1}'
    echo 'sleep 600ms'; press 0 0 ',"mods":"shift"'; drag 3 0; release 3 0; echo 'sleep 600ms'
  } | app_mouse
  sleep 2.5; cat "$dir/mouse"; rm -f "$dir/mouse"
  # A selection too large for an event is read with blob_read.
  r block call -s T resize '{"columns":1000,"rows":100}' >/dev/null
  type_line "clear; head -c 60000 /dev/zero | tr '\\0' a; echo"; sleep 1
  { press 1 0; release 1 0; press 1 0; release 1 0; press 1 0; release 1 0; echo 'sleep 300ms'; } | app_mouse
  r block call -s T blob_read '{"max_bytes":100}' | jq -c '{total, eof, data}'
  r block call -s T resize '{"columns":100,"rows":30}' >/dev/null; type_line clear; sleep .3
  scheme() { rm -f "$dir/scheme"; type_line "stty raw -echo; printf '\\033[?996n'; dd bs=1 count=9 2>/dev/null | od -c > $dir/scheme; stty sane"; for i in $(seq 1 60); do [ -s "$dir/scheme" ] && break; sleep .05; done; head -1 "$dir/scheme"; }
  scheme; r block call -s T set_theme '{"scheme":"light"}' >/dev/null; scheme
  r block call -s T set_theme '{"background":"#ffffff"}' >/dev/null; scheme
  r block call -s T set_theme '{"background":"#000000"}' >/dev/null; scheme
  # The onboarding block.
  O=$(r api call -s T session.new_block '{"flavor":"com.superlogical.onboarding.onboarding","options":{"step":"look"}}' | jq -er .block_id)
  r api call -s T session.list_blocks | jq -c '[.blocks[]|{label,flavor,placement}]|sort_by(.label)'
  r api call -s T session.describe_block "{\"block_id\":\"$O\"}" | jq -c '.block|{label,creator_name,flavor,placement}'
  for p in '{}' '{"args":{"x":1}}'; do r api call -s T com.superlogical.onboarding.state "$(echo "$p" | jq -c --arg b "$O" '. + {block_id:$b}')"; done
  for s in '{"step":"theme"}' '{"step":"theme"}' '{"step":"","y":1}' '{}'; do status=0; r api call -s T com.superlogical.onboarding.set_step "{\"block_id\":\"$O\",\"args\":$s}" >"$dir/out" 2>"$dir/err" || status=$?; printf '[%s] ' $status; cat "$dir/out" "$dir/err" | sed -E 's/stream response "[^"]*" failed: //'; done
  r api call -s T session.destroy >/dev/null
}
socket=reference; client=stock; terminal_methods 2>&1 | norm >"$dir/terminal-ref"
socket=candidate; client=stock; terminal_methods 2>&1 | norm >"$dir/terminal-ours"
# How the terminal creator starts commands and shells, and reports options.
ncreate() { sed -E -e 's#PATH "[^:]*:#PATH "SELF:#' -e 's/"session_id":"session:[^"]*"/"session_id":"S"/' -e "s#$dir#D#g" -e 's/"revision":[0-9]+/"revision":N/g' -e 's/(block|split|window|session|layer):[0-9a-f-]{36}/\1:ID/g'; }
socket=reference; client=stock; mkfakesh >/dev/null; creation 2>&1 | ncreate >"$dir/create-ref"
socket=candidate; client=stock; mkfakesh >/dev/null; creation 2>&1 | ncreate >"$dir/create-ours"
diff -u "$dir/create-ref" "$dir/create-ours" || { echo "terminal creation differs (- reference, + openrex)" >&2; exit 1; }
diff -u "$dir/terminal-ref" "$dir/terminal-ours" || { echo 'terminal block methods differ (- reference, + openrex)' >&2; exit 1; }
echo "Terminal block methods, actions, dropped files and the onboarding block matched Rex ($(grep -c . "$dir/terminal-ref") lines)."
socket=reference; client=stock; exercise | norm >"$dir/baseline"
socket=candidate; exercise | norm >"$dir/interop"; cmp "$dir/baseline" "$dir/interop"
client=openrex; exercise | norm >"$dir/native"; cmp "$dir/baseline" "$dir/native"
echo 'Block zoom, swap, move, detach, new and list matched Rex across three client/server configurations, including idempotency and closing detached blocks.'
