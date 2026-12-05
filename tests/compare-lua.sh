#!/bin/sh
# Compare stock CLI+stock daemon to OpenRex CLI+OpenRex daemon, never a user's daemon.
# sh tests/compare-lua.sh /absolute/path/to/rex /absolute/path/to/openrex
set -eu
rex=${1:?path to Rex CLI}; openrex=${2:?path to OpenRex CLI}
dir=$(mktemp -d /tmp/openrex-lua.XXXXXX); a= b= watcher=
cleanup() { for pid in "$watcher" "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
mkdir "$dir/home"
export HOME="$dir/home" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CONFIG REX_SESSION REX_WINDOW REX_BLOCK REX_CLIENT OPENREX_TOKEN OPENREX_URL OPENREX_LOCAL_ORIGIN
sock=unix://$dir/stock.sock
"$rex" --autostart=false -S "$sock" server run --state-dir "$dir/stock-state" --restore=false --listen "$sock" >"$dir/stock.log" 2>&1 & a=$!
"$openrex" server run --state-dir "$dir/ours-state" --restore=false --listen "unix://$dir/ours.sock" --http-listen 127.0.0.1:0 >"$dir/ours.log" 2>&1 & b=$!
for i in $(seq 1 100); do
  OPENREX_URL=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$dir/ours.log"); [ -n "$OPENREX_URL" ] && [ -S "$dir/stock.sock" ] && break
  kill -0 "$a" && kill -0 "$b" || exit 1; sleep .05
done
export OPENREX_URL=${OPENREX_URL:?OpenRex did not start}
printf '%s\n' '{"n":"2","nested":[true,"ok"]}' >"$dir/args.json"
cat >"$dir/watch.lua" <<'LUA'
local handled = false
rex.on('terminal.child_exited', function(ctx, e)
  if e.exit_code ~= 23 then return end
  assert(not handled and e.type == 'block_event' and e.payload.exit_code == 23)
  assert(ctx.block_id == e.block_id and ctx.session_id == rex.session_id)
  assert(e.creator_name == 'com.superlogical.terminal' and e.name == 'child_exited')
  assert(rex.session.set_label{label='observed'})
  handled = true
  rex.after(0,function(ctx) assert(ctx.origin=='timer');rex.stop(23) end)
end)
print('ready')
local e,ctx=rex.wait('com.superlogical.terminal.child_exited',function(ev) return ev.exit_code==23 end,3)
assert(e and e.block_id==ctx.block_id and not handled)
print('waited')
LUA
for tool in stock candidate; do
  if [ "$tool" = stock ]; then set -- "$rex" --autostart=false --timeout 3s -S "$sock"; else set -- "$openrex"; fi
  "$@" new work --shell=none -- /bin/sh >/dev/null
  "$@" do -e 'return rex.args' n=2 on=true text='"str"' 'arr=[1,false]' >"$dir/$tool.typed"
  "$@" do -e 'return rex.args' --args "@$dir/args.json" >"$dir/$tool.args"
  "$@" do -e 'return rex.args' --args '{"n":"2","nested":[true,"ok"]}' | cmp - "$dir/$tool.args"
  "$@" do -e 'local seen=0;local t;t=rex.every(.001,function(ctx) seen=seen+1;if seen==2 then t:cancel();print(ctx.origin,seen,t:active()) end end);rex.sleep(.005);print(seen)' >"$dir/$tool.timers"
  "$@" do -e 'local out={};local h=assert(rex.exec.start({"/bin/cat"},{stdin=true,stdout=function(s)out[#out+1]=s end}));assert(h:write("two words"));h:close_stdin();local r=assert(h:wait());return {code=r.code,ok=r.ok,text=table.concat(out)}' >"$dir/$tool.exec"
  "$@" do -s work --fail-fast --for 3s "$dir/watch.lua" >"$dir/$tool.watch" 2>"$dir/$tool.err" & watcher=$!
  for i in $(seq 1 80); do grep -qx ready "$dir/$tool.watch" && break; kill -0 "$watcher" || { cat "$dir/$tool.err" >&2; exit 1; }; sleep .025; done
  grep -qx ready "$dir/$tool.watch"
  "$@" run -s work --label terminator --keep-open --shell=none -- /bin/sh -c 'exit 23' >/dev/null
  code=0; wait "$watcher" || code=$?; watcher=; [ "$code" = 23 ] || { cat "$dir/$tool.err" >&2; echo "$tool watcher exited $code, expected 23" >&2; exit 1; }
  grep -qx waited "$dir/$tool.watch"
  "$@" ls --json | jq -e 'any(.sessions[];.label=="observed")' >/dev/null
  code=0; "$@" do -e 'pcall(function() rex.stop(37) end);print("continued")' >"$dir/$tool.stop" || code=$?
  [ "$code" = 37 ]; [ ! -s "$dir/$tool.stop" ]
  "$@" do -e 'print("ready");rex.wait("unused",8);print("continued")' >"$dir/$tool.disconnect" 2>"$dir/$tool.err" & watcher=$!
  for i in $(seq 1 80); do grep -qx ready "$dir/$tool.disconnect" && break; sleep .025; done
  grep -qx ready "$dir/$tool.disconnect"
  if [ "$tool" = stock ]; then kill "$a"; wait "$a" || :; a=; else kill "$b"; wait "$b" || :; b=; fi
  code=0; wait "$watcher" || code=$?; watcher=; [ "$code" = 4 ] || { cat "$dir/$tool.err" >&2; echo "$tool disconnect exited $code, expected 4" >&2; exit 1; }
done
for sample in args typed timers exec watch disconnect; do cmp "$dir/stock.$sample" "$dir/candidate.$sample"; done
printf '%s\n' 'Lua comparison passed: typed and file arguments, timer cancellation, streamed local stdin/stdout, real child exit events, handler context, stop and disconnect statuses.'
