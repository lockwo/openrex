#!/bin/sh
# Compare the client side of rex do: each Lua snippet below runs through the
# stock CLI against the reference server and through openrex against
# OpenRex, and its stdout, stderr and exit status are compared after IDs,
# pids and paths are normalized. The snippets walk the rex.* API: JSON,
# logging, timers, sleep and wait, events, calls and their errors, the
# session/block/client tables, layouts, rex.exec and process handles,
# arguments, stop statuses and Lua errors.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-lua-api.XXXXXX); a= b= c=
cleanup() { for pid in "$a" "$b" "$c"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
mkdir "$dir/home" "$dir/snip"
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
# One snippet per "-- @name" header.
awk '/^-- @/{f=sprintf("%s/snip/%03d-%s.lua", d, ++n, substr($0,5)); next} {print > f}' d="$dir" <<'LUA'
-- @json-types
print(rex.json.encode({1, "two", true, false, 1.5, {a = 1}}))
print(rex.json.encode({}), rex.json.encode(""), rex.json.encode(0), rex.json.encode(-0.25), rex.json.encode("a\"b\n\1é"))
print(rex.json.encode({b = 2, a = {c = {1}}}, {indent = true}))
print(rex.json.encode({[1] = "x", [3] = "y"}))
print(rex.json.encode({x = 1, [1] = 2}))
local v = rex.json.decode('{"a":[1,2.5,"s",true,null,{}],"b":{"c":[]}}')
print(type(v.a), #v.a, v.a[1], v.a[2], v.a[3], v.a[4], v.a[5], type(v.a[6]), type(v.b.c))
print(rex.json.decode("3"), rex.json.decode('"x"'), rex.json.decode("true"), rex.json.decode("null"))
-- @json-errors
print(pcall(rex.json.decode, "{"))
print(pcall(rex.json.decode, ""))
print(pcall(rex.json.decode))
print(pcall(rex.json.decode, 5))
print(pcall(rex.json.encode, function() end))
print(pcall(rex.json.encode, 0/0))
print(pcall(rex.json.encode, 1/0))
local t = {} t.self = t
print(pcall(rex.json.encode, t))
print(pcall(rex.json.encode))
-- @args
print(rex.json.encode(rex.args))
print(type(rex.args), rawlen(rex.args))
-- @fields
print(type(rex.session_id), type(rex.block_id), type(rex.client_id), type(rex.window_id))
print(rex.session_id ~= nil and rex.session_id:match("^session:") ~= nil)
print(type(rex.session), type(rex.block), type(rex.client), type(rex.exec), type(rex.json), type(rex.layout))
local keys = {} for k, v in pairs(rex) do keys[#keys + 1] = k .. "=" .. type(v) end table.sort(keys) print(table.concat(keys, " "))
for _, name in ipairs({"exec", "json", "layout", "block", "client", "ui", "session", "match"}) do
  local ks = {} for k, v in pairs(rex[name]) do ks[#ks + 1] = k .. "=" .. type(v) end table.sort(ks)
  print(name, table.concat(ks, " "), getmetatable(rex[name]) ~= nil)
end
print(type(rex.session.view), rex.session.view == rex.session.view, rex.session.attach ~= nil, rex.session.nope, next(rex.session))
-- @log
rex.log("plain", 1, true, nil)
rex.log()
print(pcall(rex.log, {}))
-- @sleep
print(rex.sleep(0))
print(pcall(rex.sleep, -1))
print(pcall(rex.sleep, "x"))
print(pcall(rex.sleep))
-- @timers
local n = 0
local t = rex.after(0.01, function(ctx) n = n + 1 print("after", ctx.origin) end)
print(type(t), t:active())
rex.sleep(0.05)
print(n, t:active(), t:cancel(), t:active())
print(pcall(rex.after, -1, function() end))
print(pcall(rex.after, 1))
print(pcall(rex.every, 0, function() end))
local e = rex.every(0.01, function() end) print(e:cancel(), e:cancel())
-- @call
local v = rex.call("session.list", {})
print(type(v), type(v.sessions), #v.sessions)
local r, err = rex.call("no.such.method", {})
print(r, (tostring(err):gsub('"[^"]*" failed: ', '')))
r, err = rex.call("session.rename", {session_id = "session:00000000-0000-0000-0000-000000000001", label = "x"})
print(r, (tostring(err):gsub('"[^"]*" failed: ', '')))
print(pcall(rex.call))
print(pcall(rex.call, 5))
print(pcall(rex.call, "session.list", "notatable"))
print(rex.call("session.list", 5))
print(rex.call("session.list", {1, 2}))
print(rex.call("session.list", {f = function() end}))
print(rex.session.view(5))
print(rex.block.call("com.superlogical.terminal", "pwd", "x"))
-- @session-table
print(type(rex.session.set_label), type(rex.session.view))
local ok = rex.session.set_label{label = "work2"}
print(ok ~= nil)
print(rex.call("session.view", {session_id = rex.session_id}).label)
rex.session.set_label{label = "work"}
print(pcall(rex.session.nonexistent_method))
-- @events
local id = rex.on("session_renamed", function() end)
print(type(id))
print(rex.off(id), rex.off(id))
print(pcall(rex.on, "x"))
print(pcall(rex.on))
print(pcall(rex.off))
-- @wait
local e, ctx = rex.wait("never.happens", 0.05)
print(e, ctx)
print(pcall(rex.wait))
print(pcall(rex.wait, "x", -1))
print(pcall(rex.wait, "x", function() return true end, "bad"))
-- @exec
local r = rex.exec{"/bin/sh", "-c", "echo out; echo err >&2; exit 3"}
print(r.code, r.ok, r.stdout, r.stderr, r.timed_out)
r = rex.exec({"/bin/sh", "-c", "pwd; echo $FOO"}, {cwd = "/", env = {FOO = "bar"}})
print(r.code, r.stdout)
r = rex.exec({"/bin/cat"}, {stdin = "piped"})
print(r.stdout)
r = rex.exec({"/bin/sleep", "5"}, {timeout = 0.1})
print(r.code, r.ok, r.timed_out)
print(pcall(rex.exec, {}))
print(pcall(rex.exec, {"/nonexistent/program"}))
print(pcall(rex.exec))
print(pcall(rex.exec, "echo"))
print(pcall(rex.exec, {"/bin/echo"}, {cwd = "/nonexistent"}))
-- @exec-handle
local h = rex.exec.start({"/bin/sleep", "5"})
print(type(h.pid), h:running())
print(h:signal("TERM"))
local r = h:wait(2)
print(r.code, r.ok, h:running())
h = rex.exec.start({"/bin/sleep", "5"})
print(h:kill()) r = h:wait(2) print(r.code, r.ok)
print(pcall(h.signal, h, "NOPE"))
local w, why = rex.exec.start({"/bin/sleep", "5"}):wait(0.05)
print(w, why)
h = rex.exec.start({"/bin/sleep", "5"})
print(pcall(h.wait, h, -1))
print(pcall(h.wait, h, "x"))
print(pcall(h.wait, h, 0/0))
print(pcall(h.wait, h, {}))
h:kill()
-- @exec-options
local T = "/usr/bin/true"
for _, o in ipairs({{timeout = -1}, {timeout = 0}, {timeout = 0/0}, {timeout = "x"}, {timeout = 1/0}, {cwd = 5}, {env = 5},
  {env = {A = {}}}, {env = {[1] = "x"}}, {env = {["A=B"] = "x"}}, {env = {A = false, B = 5}}, {text = 5}, {clear_env = "x"},
  {stdout = 5}, {stderr = "x"}, {stdout = function() end}, {stdin = 5}, {stdin = true}, {stdin = false}, {detach = true}, {detach = false}, {nope = 1}}) do
  local r, err = rex.exec({T}, o) print(r and r.code, err)
end
for _, argv in ipairs({{T, {}}, {T, true}, {T, 5}, {[2] = T}, {x = T}}) do local r, err = rex.exec(argv) print(r and r.code, err) end
print(rex.exec({T}, 5))
print(rex.exec.start({T}, {detach = 5}))
rex.after(0, function() print(rex.exec({T}, {zzz = 1}).code) rex.stop(0) end)
-- @durations
print(pcall(rex.sleep, 0/0))
print(pcall(rex.sleep, -1/0))
print(pcall(rex.every, 0/0, function() end))
print(pcall(rex.wait, "x", 0/0))
local t = rex.after(1/0, function() end) print(t:active(), t:cancel())
-- @keymap-load
local f = function() end
print(rex.bind("cmd+e", "pane.split", {direction = "down"}), rex.bind("cmd+f", f), rex.bind("nav/h", "pane.focus_left"), rex.bind(5, "pane.zoom"))
print(pcall(rex.bind, "nav/x", f))
print(pcall(rex.bind, "bad key!!", "x"))
print(pcall(rex.bind, "cmd+e", ""))
print(pcall(rex.bind, "cmd+e", 5))
print(pcall(rex.bind, "cmd+e", "x", 5))
print(pcall(rex.bind, "cmd+e", "x", {f = f}))
print(pcall(rex.bind, "Nav/x", "y"))
print(pcall(rex.bind, "nav/", "y"))
print(pcall(rex.bind))
local b = rex.bindings() for _, x in ipairs(b) do x.fn = x.fn and "fn" or nil end print(rex.json.encode(b))
for _, flt in ipairs({{key = "cmd+e"}, {mode = "nav"}, {action = "pane.zoom"}, {key = "nav/h"}}) do print(rex.json.encode(rex.bindings(flt))) end
for _, flt in ipairs({5, {nope = 1}, {key = "bad key!!"}, {key = 5}, {mode = "Bad"}}) do print(rex.json.encode(rex.bindings(flt))) end
print(rex.mode("nav", {exclusive = true}), rex.mode("other"), rex.mode("m3", {color = "red"}))
print(pcall(rex.mode, "Bad Mode")) print(pcall(rex.mode, "m2", {exclusive = "yes"})) print(pcall(rex.mode, "m4", 5)) print(pcall(rex.mode))
print(rex.json.encode(rex.modes()))
print(rex.unbind("cmd+e"), rex.unbind("cmd+f", f), rex.unbind("cmd+g", "nope"), rex.unbind({mode = "nav"}), rex.unbind({x = 1}), rex.unbind("cmd+z", 5), rex.unbind("bad key!!"), rex.unbind())
print(rex.json.encode(rex.bindings()), rex.json.encode(rex.modes()))
-- @keymap-after-load
local f = function() end
rex.after(0, function()
  for _, c in ipairs({{rex.bind, "cmd+k", f}, {rex.bind, "cmd+k", "pane.zoom"}, {rex.bind}, {rex.unbind, "cmd+k"}, {rex.unbind, "cmd+k"}, {rex.unbind, {mode = "x"}},
    {rex.mode, "x"}, {rex.bindings}, {rex.modes}, {rex.set, "a", 1}, {rex.host, {}}, {rex.action, {}}, {rex.on, "x", f}, {rex.match.under, 5}}) do
    print(pcall(unpack(c)))
  end
  rex.stop(0)
end)
-- @declarations
print(pcall(rex.host, {label = "box", endpoint = "ssh://box"}))
print(pcall(rex.host, {label = "box2", endpoints = {"ssh://a"}, id = "nope"}))
print(pcall(rex.host, {label = "box3"})) print(pcall(rex.host, {foo = 1})) print(pcall(rex.host, 5))
print(pcall(rex.set, "resume.programs", {"vim"})) print(pcall(rex.set, "resume")) print(pcall(rex.set, 5, 1))
print(pcall(rex.set, "resume.trust.x", {command = {"x", rex.match.nope}, detect = true}))
print(rex.json.encode({rex.match.any, rex.match.uuid, rex.match.nope, rex.match.uuid{prefix = "T-"}, rex.match.uuid("x", 2), rex.match.uuid(), rex.match.under("/x"), rex.match.under(5)}))
print(pcall(rex.match, "x"), type(rex.match.under), rex.match.any == rex.match.any)
print(pcall(rex.ui.input, {title = "x"})) print(pcall(rex.ui.input, {title = 5})) print(pcall(rex.ui.input, {prompt = "x"}))
print(pcall(rex.ui.pick, {title = "x", items = {"a"}})) print(pcall(rex.ui.pick, {title = "x"})) print(pcall(rex.ui.input, 5)) print(pcall(rex.ui.input))
print(rex.json.encode(rex.servers())) print(pcall(rex.server, "box")) print(pcall(rex.server, 5)) print(pcall(rex.server))
rex.action{title = "x"}
rex.action{name = "a", title = "t", run = function() rex.bind(nil) end}
rex.action{name = "a", title = "t", run = function() return 1 end, foo = 1}
rex.action{name = "b", title = "t", run = function() rex.bind(nil) end}
rex.after(0, function() print(rex.invoke("a"), pcall(rex.invoke, "b")) rex.stop(0) end)
-- @ui-options
for _, fn in ipairs({"input", "pick"}) do
  for _, o in ipairs({"placeholder", "value", "confirm", "timeout", "multiple", "allow_other", "items", "subtitle", "detail", "icon", "selected", "default", "message", "prompt", "id", "text", "cancel", "kind"}) do
    local t = {title = "x", items = {"a"}}
    t[o] = (o == "timeout") and 5 or (o == "multiple" or o == "allow_other") and true or (o == "items") and {"a"} or "v"
    print(fn, o, pcall(rex.ui[fn], t))
  end
end
for _, it in ipairs({{id = "a", nope = 1}, {id = "a", subtitle = "s", detail = "d", selected = true, title = "t"}, {title = "t"}, 5, {id = 5}, {id = ""},
  {id = "a", icon = "folder"}, {id = "a", icon = "terminal"}, {id = "a", icon = "plus"}, {id = "a", icon = "laptop"}, {id = "a", icon = 5}, {id = "a", icon = ""}, {id = "a", icon = {}}, {id = {}}, {id = "a", title = {}}, {id = "a", subtitle = true}}) do
  print(pcall(rex.ui.pick, {title = "x", items = {it}}))
end
for _, o in ipairs({{items = {"a", "a"}}, {items = {x = "a"}}, {items = {}}, {items = {"a"}, multiple = "y"}, {items = {"a"}, allow_other = 1}}) do
  o.title = "x" print(pcall(rex.ui.pick, o))
end
for _, o in ipairs({{timeout = -1}, {timeout = 0/0}, {timeout = "x"}, {multiple = 5}, {placeholder = {}}, {title = ""}}) do
  o.title = o.title or "x" print(pcall(rex.ui.input, o))
end
-- @diagnostics-then-error
rex.bind(nil)
print("p")
error("boom")
-- @stop-code
rex.stop(5)
-- @stop-plain
print("before") rex.stop()
-- @error-plain
error("boom")
-- @error-table
error({code = 1})
-- @error-runtime
local x = nil
print(x.y)
-- @return-values
return 1, "two", {three = 3}
-- @return-nil
return nil
LUA
for tool in stock candidate; do
  if [ "$tool" = stock ]; then set -- "$rex" --autostart=false --timeout 5s -S "$sock"; else set -- "$openrex"; fi
  "$@" new work --shell=none -- /bin/cat >/dev/null
  for f in "$dir"/snip/*.lua; do
    n=$(basename "$f" .lua)
    printf '## %s\n' "$n"
    code=0; "$@" do -s work "$f" k=v n=3 >"$dir/out" 2>&1 || code=$?
    sed -E "s#$dir#DIR#g; s/(session|window|block|client):[0-9a-fA-F-]+/\1:ID/g; s/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/ID/g; s/0x[0-9a-f]+/ADDR/g; s/(openrex|rex): /CLI: /" "$dir/out"
    echo "exit $code"
  done >"$dir/$tool.txt"
  "$@" kill work >/dev/null
done
# init.lua through config check and config reload, the stock CLI against
# each server, for configurations that load, fail to parse, fail at run
# time, or misuse the configuration API.
mkdir -p "$dir/config/rex"
# A module with a syntax error, for require("bad").
printf 'x y\n' >"$dir/config/rex/bad.lua"
i=0
for cfg in 'rex.bind("cmd+e", "pane.split", { direction = "down" })' 'rex.bind(' 'error("broken config")' 'rex.bind("not a key!!", "pane.split")' \
  'rex.bind("cmd+e")' 'rex.action{ name = "Bad Name", title = "x", run = function() end }' 'rex.action{ title = "x" }' 'rex.unbind(5)' \
  'rex.mode("m", { exclusive = "yes" })' 'local x = rex.json.encode({a = 1}) rex.bind("cmd+j", "pane.zoom")' 'rex.nosuch()' 'return 5' \
  'rex.bind(5, "pane.zoom")' 'rex.bindings(5) rex.bindings({nope = 1}) rex.bindings({key = "bad key!!"}) rex.bindings({key = 5})' \
  'rex.ui.input() rex.ui.input({title = "x"})' 'rex.server("x")' 'rex.on()' 'rex.on("x", function() end)' \
  'rex.call("session.list", "x") rex.session.view(5) rex.block.call("a", "b", 5)' 'error(debug.getinfo(1).source)' \
  'rex.action{name="a",title="t",run=function() end} rex.action{name="a",title="t",run=function() end}' \
  'local ok, e = pcall(error, "x") error(e)' 'rex.bind("cmd+e", "x", {f = function() end})' \
  'rex.set("resume.trust.x", {command = {"x", rex.match.nope}})' 'rex.set("resume.trust.x", {command = {"x", rex.match.uuid("x")}, detect = true})' \
  'rex.set("resume.trust.x", {command = {"x", rex.match.uuid{prefix = 5}}})' 'rex.set("resume.trust.x", {command = {"x", rex.match.under(5)}})' \
  'rex.set("resume.trust.x", {command = {"x", {match = 5}}})' 'rex.set("resume.trust.x", {command = {"x", rex.match.any{prefix = "x"}}, detect = true})' \
  'rex.set("resume.trust.x", {command = {"x", {match = "under", dir = "/a", prefix = "x"}}})' 'rex.set("resume.trust.x", {command = {"x", rex.match.uuid{x = 1}}})' \
  'local r, e = rex.exec({"/nonexistent"}) rex.bind("x!!" .. tostring(r) .. tostring(e):gsub("/", "_"), "x")' \
  'local ok, r, e = pcall(rex.exec, {}) rex.bind("x!!" .. tostring(ok) .. tostring(r) .. tostring(e), "x")' \
  'local r, e = rex.exec.start({"/nonexistent"}) rex.bind("x!!" .. tostring(r) .. tostring(e):gsub("/", "_"), "x")' \
  'local r, e = rex.exec({"/usr/bin/true"}, {cwd = "/nonexistent"}) rex.bind("x!!" .. tostring(e):gsub("/", "_"), "x")' \
  'local r = rex.exec({"/usr/bin/true"}, {nope = 1, timeout = 5}) rex.bind("x!!" .. r.code, "x")' \
  'local r, e = rex.exec({"/usr/bin/true"}, {timeout = -1}) rex.bind("x!!" .. tostring(e), "x")' \
  'require("nomod")' 'local ok, e = pcall(require, "nomod") rex.bind("x!!" .. e:gsub("/", "_"), "x")' 'require("bad")' 'error("a\nb\tc")' \
  'rex.bind("cmd+k", "pane.zoom") rex.bind("cmd+j", function() end)
rex.action{name = "probe", title = "Probe", run = function()
  local out = {}
  local function try(name, f, ...) local r = {pcall(f, ...)} local s = {} for i = 1, #r do s[#s + 1] = tostring(r[i]) end out[#out + 1] = name .. " " .. table.concat(s, " | ") end
  try("bindfn", rex.bind, "cmd+i", function() end) try("bindact", rex.bind, "cmd+i", "pane.zoom") try("bind0", rex.bind)
  try("unbind", rex.unbind, "cmd+k") try("unbindfn", rex.unbind, "cmd+j") try("unbind0", rex.unbind) try("unbindmode", rex.unbind, {mode = "x"})
  try("mode", rex.mode, "x") try("bindings", rex.bindings) try("modes", rex.modes) try("set", rex.set, "a", 1) try("host", rex.host, {})
  try("action", rex.action, {}) try("on", rex.on, "x", function() end) try("server", rex.server, "x") try("ui0", rex.ui.input) try("ui1", rex.ui.input, {prompt = "x"})
  try("call", rex.call, "session.list", "x") try("json", rex.json.decode, 5)
  return table.concat(out, "\n")
end }'; do
  i=$((i+1)); printf '%s\n' "$cfg" >"$dir/config/rex/init.lua"
  for side in stock ours; do
    {
      printf '## config %d %s\n' "$i" "$cfg"
      code=0; "$rex" --autostart=false --timeout 5s -S "unix://$dir/$side.sock" config reload >"$dir/out" 2>&1 || code=$?
      sed -E "s#$dir#DIR#g; s/$side.sock/SOCK/g" "$dir/out"; echo "reload exit $code"
      "$rex" --autostart=false --timeout 5s -S "unix://$dir/$side.sock" keymap 2>&1 | grep -E 'cmd\+[eijk]|^Error' | sed -E "s#$dir#DIR#g" || :
      case $cfg in *probe*)
        "$rex" --autostart=false --timeout 5s -S "unix://$dir/$side.sock" do probe 2>&1 | sed -E "s#$dir#DIR#g; s/0x[0-9a-f]+/ADDR/g"
        "$rex" --autostart=false --timeout 5s -S "unix://$dir/$side.sock" keymap 2>&1 | grep -E 'cmd\+[eijk]' || : ;;
      esac
    } >>"$dir/config.$side"
  done
done
cat "$dir/config.stock" >>"$dir/stock.txt"; cat "$dir/config.ours" >>"$dir/candidate.txt"
# rex.server with a real host: each side runs a server at its default
# socket in a home of its own, adds that socket as the host "peer", and
# calls it from a rex do script.
cat >"$dir/peer.lua" <<'LUA'
print(rex.json.encode(rex.servers()))
local s = rex.server("peer")
local ks = {} for k, v in pairs(s) do ks[#ks + 1] = k .. "=" .. type(v) end table.sort(ks) print(table.concat(ks, " "))
print(s == rex.server("peer"), getmetatable(s) ~= nil, pcall(rex.server, "PEER"))
local v, e = s.call("session.list", {}) print(type(v), v and #v.sessions, e)
print(s.call("session.list", "x"))
print(s.call("no.such", {}))
print(s.call("session.list", {f = function() end}))
print(s.session.view({}))
print(s.session.view({session_id = rex.session_id}) ~= nil)
print(s.session.list_blocks(5))
print(s.session.nope, type(s.session.attach), next(s.session))
print(s.block.call("com.superlogical.terminal", "pwd", {}))
print(s.block.call("com.superlogical.terminal", "pwd", {session_id = rex.session_id}))
print(pcall(s.call))
print(pcall(rex.server, "nope"))
for _, name in ipairs({"gone", "dead", "dead2"}) do
  local f = rex.server(name) print(name, f.call("session.list", {})) print(f.session.view({})) print(f.block.call("a", "b", {}))
end
LUA
for side in stock ours; do
  h=$dir/peer-$side; mkdir -p "$h/home"
  if [ "$side" = stock ]; then set -- "$rex"; extra=; else set -- "$openrex"; extra="--http-listen 127.0.0.1:0"; fi
  # shellcheck disable=SC2086
  HOME=$h/home XDG_CONFIG_HOME=$h/config XDG_STATE_HOME=$h/state "$@" server run --restore=false --state-dir "$h/st" $extra >"$h/log" 2>&1 & c=$!
  sock=
  for i in $(seq 1 100); do sock=$(find "$h/home" -name '*.sock' 2>/dev/null | head -1); [ -n "$sock" ] && break; kill -0 "$c" || exit 1; sleep .05; done
  {
    echo "## rex.server peer"
    env -u OPENREX_URL HOME="$h/home" XDG_CONFIG_HOME="$h/config" XDG_STATE_HOME="$h/state" "$@" --autostart=false hosts add peer "unix://$sock"
    for host in "gone unix:///nonexistent/rex.sock" "dead 127.0.0.1:1" "dead2 http://127.0.0.1:1"; do
      # shellcheck disable=SC2086
      env -u OPENREX_URL HOME="$h/home" XDG_CONFIG_HOME="$h/config" XDG_STATE_HOME="$h/state" "$@" --autostart=false hosts add $host >/dev/null
    done
    env -u OPENREX_URL HOME="$h/home" XDG_CONFIG_HOME="$h/config" XDG_STATE_HOME="$h/state" "$@" --autostart=false new work --shell=none -- /bin/cat >/dev/null
    code=0; env -u OPENREX_URL HOME="$h/home" XDG_CONFIG_HOME="$h/config" XDG_STATE_HOME="$h/state" "$@" --autostart=false do -s work "$dir/peer.lua" >"$dir/out" 2>&1 || code=$?
    sed -E "s#$dir#DIR#g; s/(session|window|block|client):[0-9a-fA-F-]+/\1:ID/g; s/0x[0-9a-f]+/ADDR/g" "$dir/out"; echo "exit $code"
  } >>"$dir/peer.$side"
  kill "$c"; wait "$c" 2>/dev/null || :; c=
done
cat "$dir/peer.stock" >>"$dir/stock.txt"; cat "$dir/peer.ours" >>"$dir/candidate.txt"
# OPENREX_KEEP=DIR keeps both transcripts.
[ -z "${OPENREX_KEEP:-}" ] || cp "$dir/stock.txt" "$dir/candidate.txt" "$OPENREX_KEEP/"
diff "$dir/stock.txt" "$dir/candidate.txt" || exit 1
echo 'Lua API comparison passed: rex.json, rex.args, the rex table, rex.log, sleep, timers and durations, rex.call results and errors, session namespace, rex.on, rex.wait, rex.exec options and process handles, key bindings, modes, actions, hosts, settings, matchers, prompts, servers, diagnostics, stop statuses, Lua errors, returned values, and init.lua loads and actions.'
