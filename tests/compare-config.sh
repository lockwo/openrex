#!/bin/sh
# Compare init.lua handling between the reference server and OpenRex through
# the stock CLI: config reload, keymap with and without a client request,
# config actions through rex do and client.action, client.perform answered
# by a script client with client.reply, and the keymap_changed event.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-config.XXXXXX)
a= b=
cleanup() { for pid in "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
# The app client is built before HOME moves, so it uses the usual Go caches.
app="$dir/configapp"
(cd "$(dirname "$0")/.." && go build -o "$app" ./tests/configapp)
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION REX_CONFIG OPENREX_TOKEN OPENREX_URL
mkdir -p "$dir/config/rex"
cat >"$dir/config/rex/init.lua" <<'LUA'
rex.bind("cmd+e", "pane.split", { direction = "down" })
rex.action{ name = "dev_layout", title = "Open Dev Layout", description = "Dev layout", args = { branch = "string", n = "integer?" }, run = function(ctx, args)
  return { origin = ctx.origin, branch = args.branch }
end }
rex.action{ name = "nothing", title = "Nothing", category = "Misc", keywords = "a b", repeats = true, run = function(ctx, args) end }
rex.action{ name = "boom", title = "Boom", run = function(ctx, args) error("kaboom") end }
rex.action{ name = "queue", title = "Queue", run = function(ctx, args) rex.client.queue("pane.zoom", { x = 1 }) rex.client.queue("pane.split") return true end }
rex.unbind("cmd+d")
rex.bind("ctrl+b>c", "pane.split")
rex.bind("cmd+g", "dev_layout", { branch = 3 })
rex.bind("ctrl+g", function(ctx, ev) return true end)
rex.mode("resize", { exclusive = true })
rex.bind("resize/left", "pane.resize", { direction = "left" })
rex.unbind("resize/escape")
rex.bind("cmd+k", "pane.zoom")
rex.bind("cmd+k>s", "pane.zoom")
rex.bind({ "cmd+x" }, "pane.zoom")
rex.bind("ctrl+y", function(ctx, ev) rex.session.set_label{ label = "keyed " .. ev.keybinding .. " " .. ev.physical_keybinding } return true end)
rex.bind("ctrl+u", function(ctx, ev) return false end)
rex.bind("ctrl+x>ctrl+s", function(ctx, ev) rex.session.set_label{ label = "seq " .. table.concat(ev.prefix, ",") } return true end)
rex.bind("ctrl+e", function(ctx, ev) error("bad key") end)
rex.action{ name = "ex", title = "Ex", run = function(ctx, args)
  local out = {}
  local h, err = rex.exec.start({ "/bin/sh", "-c", "echo a; sleep 0.2; echo b 1>&2; sleep 0.2; cat; exit 3" }, { stdin = true, stdout = function(s) out[#out+1] = "o:" .. s end, stderr = function(s) out[#out+1] = "e:" .. s end })
  h:write("in\n"); h:close_stdin()
  local res = h:wait(5)
  local w, why = rex.exec.start({ "/bin/sleep", "5" }):wait(0.1)
  return { out = out, code = res.code, ok = res.ok, running = h:running(), pid = type(h.pid), w = w, why = why }
end }
rex.action{ name = "exlate", title = "Ex late", run = function(ctx, args)
  late = {}
  rex.exec.start({ "/bin/sh", "-c", "echo y" }, { stdout = function(s) late[#late+1] = s end })
  local t0 = os.clock(); while os.clock() - t0 < 0.3 do end
  return { n = #late }
end }
rex.action{ name = "exlater", title = "Ex later", run = function(ctx, args) return { late = late } end }
rex.action{ name = "ask", title = "Ask", run = function(ctx, args)
  local text, why, detail = rex.ui.input{ title = "Name?", placeholder = "p", value = "v", confirm = "Go", timeout = 2 }
  return { text = text, why = why, detail = detail }
end }
rex.action{ name = "pick", title = "Pick", run = function(ctx, args)
  local id, why = rex.ui.pick{ title = "Fruit", items = { "Apple", { id = "b", title = "Banana", subtitle = "y", icon = "star", detail = "d", selected = true } }, multiple = true, timeout = 2 }
  return { id = id, why = why }
end }
rex.action{ name = "guarded", title = "Guarded", run = function(ctx, args) return { pcall(rex.ui.input, { title = "x" }) } end }
rex.action{ name = "notitle", title = "No title", run = function(ctx, args) return { pcall(rex.ui.input, {}) } end }
rex.action{ name = "remote", title = "Remote", run = function(ctx, args) local v, e = rex.server("other").call("session.list", {}) return { v = v, e = e, servers = rex.servers() } end }
LUA
cat >"$dir/keys.lua" <<'LUA'
local s = rex.session_id
local function key(k, extra)
  local a = { session_id = s, key = k }
  for kk, v in pairs(extra or {}) do a[kk] = v end
  local r, e = rex.call("client.key", a)
  print(rex.json.encode(r), (tostring(e):gsub('stream response "[^"]*" failed: ', '')))
  print(rex.call("session.view", { session_id = s }).label)
end
key({ key = "key_y", mods = "ctrl", unshifted_codepoint = 121, action = "press" })
key({ key = "key_y", mods = "ctrl", action = "release" })
key({ key = "key_u", mods = "ctrl", unshifted_codepoint = 117, action = "press" })
key({ key = "key_s", mods = "ctrl", unshifted_codepoint = 115, action = "press" }, { prefix = { "Ctrl+X" } })
key({ key = "key_s", mods = "ctrl", unshifted_codepoint = 115, action = "press" }, { prefix = { "ctrl+hoem" } })
key({ key = "key_e", mods = "ctrl", unshifted_codepoint = 101, action = "press" })
LUA
cat >"$dir/req.json" <<'JSON'
{"actions":[{"name":"pane.split","kind":"client","title":"Split Pane"},{"name":"pane.zoom"},{"name":"pane.close"},{"name":"client.mode.enter"}],
 "defaults":[{"name":"default","bindings":[{"keys":["cmd+d"],"action":"pane.split","args":{"direction":"right"}},{"keys":["cmd+w"],"action":"pane.close"},{"keys":["ctrl+b"],"action":"pane.zoom"},{"keys":["cmd+Q"],"action":"pane.zoom"},{"keys":["cmd+wat"],"action":"pane.zoom"}]}],
 "overrides":[{"name":"settings","bindings":[{"keys":["cmd+w"],"action":"pane.split"},{"keys":["cmd+y"],"action":"nope.action"},{"keys":["cmd+m"],"action":"client.mode.enter","args":{"name":"zzz"}}],"removals":[{"keys":["cmd+x"]}]}],
 "server_actions":"configured"}
JSON
# A script client that answers requests made of it.
cat >"$dir/client.lua" <<'LUA'
for _, c in ipairs(rex.call("client.list", {}).clients) do print("client", c.client_id) end
for _, n in ipairs({"client_perform_requested", "keymap_changed", "client_performed"}) do
  rex.on(n, function(ctx, ev)
    print(n, rex.json.encode(ev.payload))
    if n == "client_perform_requested" then
      if ev.action == "refuse" then rex.call("client.reply", {call_id = ev.call_id, error = {code = "refused", message = "nope"}})
      elseif ev.action ~= "slow" then rex.call("client.reply", {call_id = ev.call_id, result = {did = ev.action}}) end
    end
  end)
end
LUA
r() { "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@"; }
start() {
  socket=$1
  if [ "$socket" = reference ]; then
    "$rex" server run --listen "unix://$dir/reference" --restore=false --state-dir "$dir/ref-state" >"$dir/ref.log" 2>&1 & a=$!
  else
    "$openrex" server run --listen "unix://$dir/candidate" --http-listen 127.0.0.1:0 --restore=false >"$dir/ours.log" 2>&1 & b=$!
  fi
  for i in $(seq 1 100); do [ -S "$dir/$socket" ] && r server status >/dev/null 2>&1 && break; sleep .05; done
}
exercise() {
  set +e
  r api call server.status | jq -c '.config.generation'
  r keymap; echo "rc=$?"
  r keymap --request "$dir/req.json"; echo "rc=$?"
  r keymap --request "$dir/req.json" --json 2>/dev/null | jq -c '.bindings, .diagnostics, .modes, [.actions[]|.name]'
  r config reload --json; echo "rc=$?"
  for c in "dev_layout branch=main" "dev_layout --origin key branch=a" "nothing" "boom" "queue" "nosuch" "pane.split"; do r do $c; echo "rc=$?"; done
  for p in '{}' '{"action":"nosuch"}' '{"action":"pane.split"}' '{"action":"dev_layout","args":5}' '{"action":"dev_layout","origin":"script"}' '{"action":"queue"}' '{"action":"dev_layout","server":"x"}'; do r api call client.action "$p"; echo "rc=$?"; done
  for p in '{"client_id":"x"}' '{"bindings":[]}' '{"defaults":[{"name":"a:b"}]}'; do r api call client.keymap "$p"; echo "rc=$?"; done
  for p in '{}' '{"call_id":"1"}' '{"call_id":"9","result":null}'; do r api call client.reply "$p"; echo "rc=$?"; done
  # Keys bound to Lua functions, through client.key.
  r new Keys --shell=none -- /bin/cat >/dev/null
  r do -s Keys "$dir/keys.lua"
  r do ex; echo "rc=$?"
  r do exlate; echo "rc=$?"; r do exlater
  # rex.ui prompts, answered by an app client. Each action runs once the
  # server has welcomed the app, which a loaded machine can take a while to
  # reach.
  prompter() {
    rm -f "$dir/app.ready"
    "$app" -socket "$dir/$socket" -ready "$dir/app.ready" "$@" >"$dir/app.out" 2>&1 & p=$!
    for _ in $(seq 1 200); do [ -e "$dir/app.ready" ] && break; kill -0 "$p" 2>/dev/null || break; sleep .05; done
    if [ ! -e "$dir/app.ready" ]; then
      cat "$dir/app.out" >&2
      echo "The prompt client did not become ready" >&2
      kill "$p" 2>/dev/null || :
      wait "$p" 2>/dev/null || :
      exit 1
    fi
  }
  for answer in '{"text":"Ada"}' '{"cancelled":true}' 'error:not_supported' 'error:internal' ''; do
    prompter -prompt "$answer" -for 3s
    r do ask; echo "rc=$?"; wait "$p" || :; cat "$dir/app.out"
  done
  prompter -prompt '{"ids":["zzz"]}' -for 3s
  r do pick; echo "rc=$?"; wait "$p" || :; cat "$dir/app.out"
  prompter -prompt '{"ids":["Apple","b"]}' -for 2s
  r do pick; echo "rc=$?"; wait "$p" || :; cat "$dir/app.out"
  r do ask; echo "rc=$?"
  r do guarded; r do notitle
  # ordered_after, and calls to another server through the client. The
  # focus waits for the attach's reply: sent at once, Rex may take it
  # before the stream is attached and refuse it, run to run.
  sid=$(r ls --json | jq -r '.sessions[]|select(.label|test("^(keyed|seq)"))|.session_id')
  "$app" -socket "$dir/$socket" -call '{"sessions":[{"label":"far"}]}' -for 3s \
    '{"type":"request","id":"a1","method":"client.action","payload":{"action":"nothing"}}' \
    "{\"type\":\"request\",\"id\":\"a2\",\"method\":\"session.attach\",\"payload\":{\"session_id\":\"$sid\"}}" \
    '{"type":"request","id":"a3","method":"client.action","payload":{"action":"nothing"}}' \
    await:a2 \
    "{\"type\":\"request\",\"id\":\"a4\",\"method\":\"session.focus_next_pane\",\"payload\":{\"session_id\":\"$sid\"}}" \
    '{"type":"request","id":"a5","method":"client.action","payload":{"action":"nothing"}}' \
    '{"type":"request","id":"a6","method":"client.action","payload":{"action":"remote","servers":[{"name":"other","id":"srv-1"}],"server":"other","session_id":"session:00000000-0000-4000-8000-000000000000"}}' |
    grep -v '^response a2 '
  "$app" -socket "$dir/$socket" -call 'error:not_found' -for 2s \
    '{"type":"request","id":"b1","method":"client.action","payload":{"action":"remote","servers":[{"name":"other","id":"srv-1"}]}}'
  r api call client.set_script '{"scripts":[{"name":"s.lua","source":"rex.bind(\"ctrl+g\", function() return true end)\nrex.bind(\"ctrl+hoem\",\"pane.zoom\")"}]}'; echo "rc=$?"
  r do "$dir/client.lua" --all --for 4s >"$dir/client.$socket" 2>&1 & c=$!
  sleep 1.2; id=$(awk '/^client/{print $2}' "$dir/client.$socket" | tail -1)
  r api call client.perform "{\"client_id\":\"$id\",\"action\":\"pane.split\",\"args\":{\"direction\":\"right\"},\"origin\":\"cli\"}"; echo "rc=$?"
  r api call client.perform "{\"client_id\":\"$id\",\"action\":\"refuse\"}"; echo "rc=$?"
  r api call client.perform "{\"client_id\":\"$id\",\"action\":\"slow\",\"timeout_ms\":300}"; echo "rc=$?"
  r api call client.perform '{"client_id":"client:00000000-0000-4000-8000-000000000000","action":"x"}'; echo "rc=$?"
  r -C "$id" do queue; echo "rc=$?"
  r config reload >/dev/null || :
  wait "$c" || :
  grep -v '^client	' "$dir/client.$socket"
  # The hash covers modules that init.lua loads with require.
  cp "$dir/config/rex/init.lua" "$dir/init.orig"
  mkdir -p "$dir/config/rex/sub" "$dir/config/rex/pkg"
  printf 'return { k = "cmd+j" }\n' >"$dir/config/rex/sub/keys.lua"
  printf 'return "pane.zoom"\n' >"$dir/config/rex/pkg/init.lua"
  printf 'local k = require("sub.keys")\nrex.bind(k.k, require("pkg"))\n' >"$dir/config/rex/init.lua"
  r config reload --json; r api call server.status | jq -c .config.hash
  cp "$dir/init.orig" "$dir/config/rex/init.lua"; rm -r "$dir/config/rex/sub" "$dir/config/rex/pkg"
  r config reload >/dev/null; r api call server.status | jq -c .config.hash
}
norm() {
  sed -E -e "s#$dir#DIR#g" -e 's/client:[0-9a-f-]{36}/CLIENT/g' -e 's/"(pid|gid)":[0-9]+,?//g' \
    -e 's/^instance: .*/instance: ID/' -e 's/"generation":[0-9]+/"generation":N/g' -e 's/generation: [0-9]+/generation: N/'
}
start reference; exercise 2>&1 | norm >"$dir/baseline"
[ "$(grep -c . "$dir/baseline")" -gt 80 ] && grep -q '^client_perform_requested' "$dir/baseline" || { cat "$dir/baseline"; exit 1; }
kill "$a"; wait "$a" 2>/dev/null || :; a=
start candidate; exercise 2>&1 | norm >"$dir/interop"
diff "$dir/baseline" "$dir/interop" || { echo '--- reference ---'; cat "$dir/baseline"; exit 1; }
echo 'Config handling matched Rex: Lua key functions through client.key, rex.exec.start, rex.ui prompts answered by an app, ordered_after, calls to other servers, keymap layering, removals, modes, sequence conflicts and argument checks, reload, rex do and client.action results and errors, client.keymap and client.reply errors, client.set_script, client.perform with client.reply, timeouts and refusals, and client_performed and keymap_changed events.'
