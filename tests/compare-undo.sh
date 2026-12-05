#!/bin/sh
# Compare undoable closes, client.undo_close, block ownership,
# block_creator.list, lenient layout keys and shell=none with login:true
# between the reference server and OpenRex. A `rex do` Lua script is one
# client, so it can close and then undo; a nested `rex api call` is another.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-undo.XXXXXX)
a= b= ev=
cleanup() { for pid in "$ev" "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_TOKEN OPENREX_URL
r() { "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@"; }
start() {
  socket=$1
  if [ "$socket" = reference ]; then
    "$rex" server run --listen "unix://$dir/reference" --restore=false --state-dir "$dir/ref-state" >"$dir/ref.log" 2>&1 & a=$!
    for i in $(seq 1 100); do [ -S "$dir/reference" ] && r server status >/dev/null 2>&1 && break; kill -0 "$a" || exit 1; sleep .05; done
  else
    "$openrex" server run --listen "unix://$dir/candidate" --http-listen 127.0.0.1:0 --restore=false >"$dir/ours.log" 2>&1 & b=$!
    for i in $(seq 1 100); do [ -S "$dir/candidate" ] && r server status >/dev/null 2>&1 && break; kill -0 "$b" || exit 1; sleep .05; done
  fi
}
# IDs differ between servers: name each one by kind and order of appearance.
cat >"$dir/names.lua" <<'EOF'
local M, seen, n = {}, {}, {}
function M.name(id)
  if id == nil then return "-" end
  if not seen[id] then local k = id:match("^(%a+)") or "x"; n[k] = (n[k] or 0) + 1; seen[id] = k .. n[k] end
  return seen[id]
end
local function tree(node)
  if node == nil then return "nil" end
  if node.block_id then return M.name(node.block_id) end
  local s = node.split
  return "(" .. tree(s.before) .. (s.direction == "horizontal" and "|" or "/") .. tree(s.after) .. " " .. M.name(s.split_id) .. " " .. s.ratio .. ")"
end
function M.view(s)
  local v, e = rex.call("session.view", {session_id = s or rex.session_id})
  if not v then return M.err(e) end
  local out = "rev" .. v.revision .. " active=" .. M.name(v.active_window_id)
  for _, w in ipairs(v.windows or {}) do
    out = out .. " [" .. M.name(w.window_id) .. " " .. w.label:gsub("%x+$", "ID") .. " f=" .. M.name(w.focused_block_id) .. (w.zoomed_block_id and (" z=" .. M.name(w.zoomed_block_id)) or "")
    for _, l in ipairs(w.layers) do
      out = out .. " " .. l.kind .. ":" .. tree(l.layout)
      for _, b in ipairs(l.blocks) do if b.owner then out = out .. " own(" .. M.name(b.block_id) .. "=" .. M.name(b.owner) .. ")" end end
    end
    out = out .. "]"
  end
  return out
end
function M.err(e) return "ERR " .. tostring(e):gsub('stream response "[^"]*" failed: ', ''):gsub("(%a+):%x[%x-]+", "%1:ID") end
function M.call(m, a) local r, e = rex.call(m, a); if r == nil then return M.err(e) end return r end
local cmd = {"/bin/sleep", "999"}
function M.split(b, dir)
  local r = M.call("session.new_split", {session_id = rex.session_id, anchor_id = b, direction = dir or "horizontal", side = "after",
    layout = {block = {flavor = "com.superlogical.terminal.shell", options = {shell = "none", command = cmd}}}})
  return r.block_ids and r.block_ids[1] or r
end
function M.win() return M.call("session.new_window", {session_id = rex.session_id, layout = {block = {flavor = "com.superlogical.terminal.shell", options = {shell = "none", command = cmd}}}}) end
function M.close(b, u) local r = M.call("block.close", {session_id = rex.session_id, block_id = b, undoable = (u ~= false)}); return type(r) == "table" and r.revision or r end
function M.undo()
  local r = M.call("client.undo_close", {})
  if type(r) == "table" then return M.name(r.session_id) .. " " .. M.name(r.window_id) .. " " .. M.name(r.block_id) end
  return r
end
function M.owners(r) if type(r) ~= "table" then return r end local o = {} for _, b in ipairs(r.blocks) do o[#o + 1] = M.name(b.block_id) .. "=" .. M.name(b.owner) end return table.concat(o, ",") end
return M
EOF
cat >"$dir/undo.lua" <<'EOF'
package.path = rex.args.dir .. "/?.lua;" .. package.path
local L = require("names")
local s = rex.session_id
local v = rex.call("session.view", {session_id = s})
L.name(s); L.name(v.windows[1].window_id)
local A = v.windows[1].focused_block_id
L.name(A)
local me = rex.call("session.list_clients", {session_id = s})
local B = L.split(A)
local C = L.split(A, "vertical")
print("start", L.view())
print("close B", L.close(B), L.view())
print("list held", #rex.call("session.list_blocks", {session_id = s}).blocks)
print("describe held", L.err(select(2, rex.call("session.describe_block", {session_id = s, block_id = B}))))
local other = rex.exec{rex.args.rex, "--autostart=false", "-S", rex.args.server, "api", "call", "client.undo_close"}
print("other client undo", other.code, (other.stderr:gsub('stream response "[^"]*" failed: ', ''):gsub("\n", "")))
local D = L.split(A)
print("split A", L.view())
print("undo", L.undo(), L.view())
print("undo again", L.undo())
print("client_id", L.err(select(2, rex.call("client.undo_close", {client_id = "client:00000000-0000-4000-8000-000000000000"}))))
-- The anchor closes for good: the block comes back in a window of its own.
print("close C", L.close(C))
print("close A", L.close(A, false), L.view())
print("undo", L.undo(), L.view())
-- A window's last block takes the window with it.
local w = L.win()
L.name(w.window_id)
print("close last", L.close(w.block_ids[1]), L.view())
print("undo", L.undo(), L.view())
-- Windows return at their place, with their zoom.
L.call("session.zoom_block", {session_id = s, block_id = w.block_ids[1], zoom = true})
L.call("session.focus_window", {session_id = s, window_id = v.windows[1].window_id})
print("close window", L.call("session.close_window", {session_id = s, window_id = w.window_id, undoable = true}).revision, L.view())
print("close window again", L.err(select(2, rex.call("session.close_window", {session_id = s, window_id = w.window_id, undoable = true}))))
print("undo", L.undo(), L.view())
-- Undo order is newest first.
local P, Q = L.split(D), L.split(B)
L.close(P); L.close(Q)
print("undo Q", L.undo()); print("undo P", L.undo(), L.view())
-- A detached block closes at once.
local nb = L.call("session.new_block", {session_id = s, flavor = "com.superlogical.terminal.shell", options = {shell = "none", command = {"/bin/sleep", "999"}}})
print("detached", L.close(nb.block_id), L.undo())
-- Ownership.
print("own all", L.owners(L.call("session.own_block", {session_id = s})), L.view())
print("own bad mode", L.err(select(2, rex.call("session.own_block", {session_id = s, mode = "steal"}))))
print("own bad id", L.err(select(2, rex.call("session.own_block", {session_id = s, block_ids = {"nope"}}))))
print("own missing", L.err(select(2, rex.call("session.own_block", {session_id = s, block_ids = {"block:00000000-0000-4000-8000-000000000000"}}))))
print("own repeat", L.owners(L.call("session.own_block", {session_id = s, block_ids = {D, B, D}})))
print("disown", L.owners(L.call("session.disown_block", {session_id = s, block_ids = {D}})))
print("disown again", L.owners(L.call("session.disown_block", {session_id = s, block_ids = {D}})))
print("request", L.owners(L.call("session.own_block", {session_id = s, block_ids = {D}, mode = "request"})))
local list = rex.call("session.list_blocks", {session_id = s})
local owned = 0
for _, b in ipairs(list.blocks) do if b.owner then owned = owned + 1 end end
print("listed owners", owned, #list.blocks)
print("size owner", L.name(L.call("com.superlogical.terminal.size", {session_id = s, block_id = D, args = {}}).owner))
-- The session itself.
print("destroy", L.call("session.destroy", {session_id = s, undoable = true}) and "ok")
print("view hidden", L.err(select(2, rex.call("session.view", {session_id = s}))))
local names = {}
for _, x in ipairs(rex.call("session.list", {}).sessions) do names[#names + 1] = x.label end
print("list hidden", table.concat(names, ","))
print("undo session", L.undo())
names = {}
for _, x in ipairs(rex.call("session.list", {}).sessions) do names[#names + 1] = x.label end
print("list back", table.concat(names, ","))
print("view unattached", L.err(select(2, rex.call("session.view", {session_id = s}))))
print("nothing", L.undo())
EOF
exercise() {
  r new Before --shell=none -- /bin/sleep 999 >/dev/null
  r new Undo --shell=none -- /bin/sleep 999 >/dev/null
  r new After --shell=none -- /bin/sleep 999 >/dev/null
  r events -s Undo --json >"$dir/events.$socket" 2>/dev/null & ev=$!
  sleep .3
  r do -s Undo "$dir/undo.lua" dir="$dir" rex="$rex" server="unix://$dir/$socket" 2>&1
  sleep .3; kill "$ev" 2>/dev/null; wait "$ev" 2>/dev/null || :; ev=
  # Events, with IDs named by order of appearance and client noise dropped.
  jq -c 'select(.type=="session_event")|.payload.event|select(.type|test("^(block_owner_changed|block_closed|block_created|window_closed|window_created|active_window_changed|session_view_changed)$"))|[.type,(.payload.revision//.payload.block_id//.payload.window_id),.payload.owner,.payload.previous,.payload.reason]' "$dir/events.$socket" |
    awk '{ while (match($0, /(block|window|client):[0-9a-f-]+/)) { id = substr($0, RSTART, RLENGTH); k = substr(id, 1, index(id, ":") - 1); if (!(id in n)) n[id] = k (++c[k]); $0 = substr($0, 1, RSTART - 1) n[id] substr($0, RSTART + RLENGTH) } print }'
  # Unknown layout and option keys are ignored at every level.
  sid=$(r ls --json | jq -r '.sessions[]|select(.label=="Before").session_id')
  blk='"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","command":["/bin/sleep","9"],"zzz":1}'
  r api call -s Before session.new_window "{\"session_id\":\"$sid\",\"layout\":{\"block\":{$blk,\"bogus\":1},\"junk\":2},\"top\":3}" | jq -c '{w:(.window_id|startswith("window:")),n:(.block_ids|length)}'
  r api call session.create "{\"label\":\"Loose\",\"initial_windows\":[{\"layout\":{\"block\":{$blk,\"q\":2},\"w\":1},\"zz\":3}]}" | jq -c '{s:(.session_id|startswith("session:"))}'
  # shell=none with login:true runs through login(1) with a login argv[0].
  out=$(r api call -s Before session.new_window "{\"session_id\":\"$sid\",\"layout\":{\"block\":{\"flavor\":\"com.superlogical.terminal.shell\",\"options\":{\"shell\":\"none\",\"login\":true,\"command\":[\"/bin/sh\",\"-c\",\"echo argv0=\$0; ps -o comm= -p \$PPID; sleep 30\"]}}}}")
  lb=$(echo "$out" | jq -r '.block_ids[0]'); sleep 1
  r capture -b "$lb" --trim | grep -E '^(argv0=|login|/usr/bin/login)'
  # Without a login key too: only login:false starts the command directly.
  out=$(r api call -s Before session.new_window "{\"session_id\":\"$sid\",\"layout\":{\"block\":{\"flavor\":\"com.superlogical.terminal.shell\",\"options\":{\"shell\":\"none\",\"command\":[\"/bin/sh\",\"-c\",\"echo argv0=\$0; sleep 30\"]}}}}")
  lb=$(echo "$out" | jq -r '.block_ids[0]'); sleep 1
  r capture -b "$lb" --trim | grep -E '^argv0='
  # block_creator.list: the terminal creator and its flavor.
  r api call block_creator.list | jq -c --arg h "$(r server status --json | jq -r .host_id)" '[.creators[]|select(.name=="com.superlogical.terminal")|{name,title,host:(.host_id==$h),flavors:[.flavors[]|{name,flavor,title,opts:([.options_schema.properties|keys[]|select(.=="cwd" or .=="command" or .=="shell" or .=="login" or .=="exit")])}],methods:([.api.methods|keys[]|select(.=="format" or .=="write" or .=="resize")])}]'
}
start reference; exercise >"$dir/baseline" 2>&1 || { cat "$dir/baseline"; exit 1; }
kill "$a"; wait "$a" 2>/dev/null || :; a=
start candidate; exercise >"$dir/interop" 2>&1 || { cat "$dir/interop"; exit 1; }
diff "$dir/baseline" "$dir/interop" || { echo '--- reference ---'; cat "$dir/baseline"; echo '--- openrex ---'; cat "$dir/interop"; exit 1; }
echo 'Undo and ownership matched Rex: held blocks, windows and sessions, restore placement and fallbacks, per-client history, events and revisions, own/disown handoff and errors, lenient layout keys, login(1) for shell=none, and block_creator.list.'
