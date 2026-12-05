#!/bin/sh
# Compare the host list and built-in Tailscale control of the reference Rex
# server and OpenRex: hosts.list/put/remove results, validation errors,
# hosts_changed events, the stored file, the rex hosts and rex server
# tailscale commands, and -S host labels. Tailscale is never turned on: every
# server.tailscale call here either needs it off or fails before starting a
# node, so nothing contacts a control server.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-hosts.XXXXXX)
a= b= ev=
cleanup() { for pid in "$ev" "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION REX_HOME OPENREX_TOKEN OPENREX_URL
# rex hosts always talks to the default socket below XDG_RUNTIME_DIR, so each
# server listens there in its own runtime directory.
mkdir -p "$dir/ref/rex" "$dir/ours/rex"; chmod 700 "$dir/ref" "$dir/ours" "$dir/ref/rex" "$dir/ours/rex"
"$rex" server run --listen "unix://$dir/ref/rex/server.sock" --restore=false --state-dir "$dir/ref-state" >"$dir/ref.log" 2>&1 & a=$!
"$openrex" server run --listen "unix://$dir/ours/rex/server.sock" --http-listen 127.0.0.1:0 --restore=false --state-dir "$dir/ours-state" >"$dir/ours.log" 2>&1 & b=$!
for i in $(seq 1 160); do
  OPENREX_URL=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$dir/ours.log")
  [ -n "$OPENREX_URL" ] && [ -S "$dir/ref/rex/server.sock" ] && [ -S "$dir/ours/rex/server.sock" ] && break
  kill -0 "$a" && kill -0 "$b" || exit 1; sleep .05
done
: "${OPENREX_URL:?OpenRex did not start}"; export OPENREX_URL
# $side selects the server, $client the CLI under test.
sock() { echo "$dir/$side/rex/server.sock"; }
r() { XDG_RUNTIME_DIR="$dir/$side" "$rex" --autostart=false --timeout 5s -S "unix://$(sock)" "$@"; }
h() { if [ "$client" = stock ]; then XDG_RUNTIME_DIR="$dir/$side" "$rex" --autostart=false --timeout 5s hosts "$@"; else "$openrex" hosts "$@"; fi; }
ts() { if [ "$client" = stock ]; then r server tailscale "$@"; else "$openrex" server tailscale "$@"; fi; }
self() { if [ "$client" = stock ]; then echo "unix://$(sock)"; else echo "$OPENREX_URL"; fi; }
store() { if [ "$side" = ref ]; then echo "$dir/ref-state/overlay/hosts/everywhere.json"; else echo "$dir/ours-state/overlay/hosts/everywhere.json"; fi; }
# IDs, times, hashes, this machine's name and temporary paths differ between
# runs. OpenRex names itself in usage text where Rex says rex. Rex's JSON
# errors say "cannot" or "unable to", chosen at random once per process.
norm() {
  sed -E "s#$(self)#SELF#g; s#unix://$(sock)#SELF#g; s#$dir#DIR#g; s/host:[0-9a-f-]{36}/host:ID/g; s/\"updated_at\": ?\"[^\"]*\"/\"updated_at\":T/g; s/[0-9a-f]{64}/HASH/g; s/\"added_from\": ?\"[^\"]*\"/\"added_from\":A/g; s/would be [0-9]+ bytes/would be N bytes/; s/openrex/rex/g; s/control-[0-9]+/control-N/g; s/json: unable to /json: cannot /g; s/\(host_id [0-9a-f-]{36},/(host_id HOST,/g"
}
run() { set +e; "$@" >"$dir/out" 2>"$dir/err"; s=$?; set -e; printf '[%s] %s\n' "$s" "$(cat "$dir/out" "$dir/err" | norm)"; }
c() { run r api call "$@"; }

api() {
  echo "# hosts API"
  c hosts.list
  c hosts.list '{"x":1}'
  c hosts.put '{"host":{"id":"host:0199abcd-1234-7abc-8def-0123456789ab","label":"attic","endpoints":["attic.example.ts.net","192.168.1.20:7297"],"added_from":"laptop","x_custom":{"a":1},"updated_at":"2000-01-01T00:00:00Z","source":"init.lua:3"}}'
  c hosts.put '{"host":{"label":"studio","endpoints":["studio.tail1234.ts.net","b.example:9"]},"extra":1}'
  c hosts.put '{"host":{"label":"<b>&","endpoints":["x"],"icon":"\u00e9","x":null,"y":[1, 2]}}'
  c hosts.put '{"host":{"updated_at":"2001-01-01T00:00:00Z","id":"host:6F1C1D4E-2B7A-5C39-8E0F-3A9B7C5D1E2F","label":"u1","endpoints":["q"]}}'
  c hosts.put '{"host":{"id":"host:6f1c1d4e2b7a5c398e0f3a9b7c5d1e2f","label":"u2","endpoints":["q"]}}'
  c hosts.put '{"host":{"id":"host:00000000-0000-0000-0000-000000000000","label":"u3","endpoints":["q"]}}'
  c hosts.put "$(jq -cn --arg l "$(printf 'é%.0s' $(seq 64))" '{host:{label:$l,endpoints:["unix:///tmp/rex.sock","/tmp/rex.sock","ssh://u@x:22","[::1]","user@host","host:99999","\\\\.\\pipe\\x","npipe:////./pipe/x"]}}')"
  for p in '{"host":{"label":"STUDIO","endpoints":["q"]}}' '{"host":{"label":" a","endpoints":["q"]}}' '{"host":{"label":"","endpoints":["q"]}}' \
    '{"host":{"label":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","endpoints":["q"]}}' '{"host":{"label":"ok"}}' '{"host":{"label":"ok","endpoints":[]}}' \
    '{"host":{"id":"bogus","label":"ok","endpoints":["x"]}}' '{"host":{"id":"host:abc","label":"ok","endpoints":["x"]}}' '{"host":{"id":"host:6f1c1d4e-2b7a-5c39-8e0f-3a9b7c5d1e2x","label":"ok","endpoints":["x"]}}' \
    '{"host":{"id":"","label":"ok","endpoints":["x"]}}' '{"host":{"label":"ok","endpoints":["x"],"icon":5}}' '{"host":{"label":"ok","endpoints":"q"}}' '{"host":{"label":"ok","endpoints":["q",true]}}' \
    '{"host":{"label":"ok","endpoints":["q"],"label":"z"}}' '{"host":{"label":"ok","endpoints":["q"],"host_id":7}}' '{"host":{"updated_at":"x","label":"ok","endpoints":["q"]}}' \
    '{"host":"x"}' '{"host":[]}' '{"host":null}' '{}' '{"label":"ok","endpoints":["x"]}'; do
    c hosts.put "$p"
  done
  c hosts.put
  for e in '' 'tcp://1.2.3.4:5' 'ftp://x?q' 'has space' 'x/path' 'x:' ':80' 'http://' 'http://u:p@x' 'https:///x' 'http://x:abc' 'http://[::1' \
    'ssh://' 'ssh://x?q' 'unix://' 'unix://relative' 'unix:relative' 'unix:/x' 'unix:///a?q' 'unix://u@/x' 'npipe://x' 'npipe:///x' 'npipe:////./pipe/' 'x?q' 'C:\x'; do
    c hosts.put "$(jq -cn --arg e "$e" '{host:{label:"ep",endpoints:["ok.example",$e]}}')"
  done
  # Putting a host again unchanged keeps its time and sends no event.
  before=$(r api call hosts.list | jq -c '.hosts[]|select(.label=="attic")')
  c hosts.put '{"host":{"x_custom":{"a":1},"id":"host:0199abcd-1234-7abc-8def-0123456789ab","label":"attic","endpoints":["attic.example.ts.net","192.168.1.20:7297"],"added_from":"laptop"}}'
  [ "$before" = "$(r api call hosts.list | jq -c '.hosts[]|select(.label=="attic")')" ] || { echo "unchanged put changed the host" >&2; exit 1; }
  # A replacement keeps the host's place in the file.
  c hosts.put '{"host":{"id":"host:0199abcd-1234-7abc-8def-0123456789ab","label":"Attic","endpoints":["attic.example.ts.net"]}}'
  c hosts.list
  hash=$(r api call hosts.list | jq -r .hash)
  for p in '{"id":"host:0199abcd-1234-7abc-8def-000000000000"}' '{}' '{"id":null}' '{"id":"bogus"}' '{"id":"host:zz"}' '{"id":""}' '{"id":5}'; do
    c hosts.remove "$p"
  done
  c hosts.remove
  removed=$(r api call hosts.remove '{"id":"host:0199abcd-1234-7abc-8def-0123456789ab","x":1}')
  echo "$removed" | norm
  [ "$(echo "$removed" | jq -r .hash)" = "$(r api call hosts.list | jq -r .hash)" ] && [ "$hash" != "$(r api call hosts.list | jq -r .hash)" ] || { echo "remove hash does not identify the list" >&2; exit 1; }
  c hosts.remove '{"id":"host:0199abcd-1234-7abc-8def-0123456789ab"}'
  echo "# stored file"; norm <"$(store)"
  # A hand edit that broke the file, and the size limit.
  cp "$(store)" "$dir/saved"
  for content in '{bad' '{"version":2,"entries":[]}' '{"version":1,"entries":[{"label":"a"}]}'; do
    printf '%s\n' "$content" >"$(store)"
    c hosts.list; c hosts.put '{"host":{"label":"zz","endpoints":["q"]}}'; c hosts.remove '{"id":"host:0199abcd-1234-7abc-8def-0123456789ab"}'
  done
  printf '{"version":1}\n' >"$(store)"; c hosts.list
  cp "$dir/saved" "$(store)"
  pad=$(head -c 600000 /dev/zero | tr '\0' a)
  printf '{"host":{"label":"big1","endpoints":["q"],"pad":"%s"}}' "$pad" >"$dir/big1"; printf '{"host":{"label":"big2","endpoints":["q"],"pad":"%s"}}' "$pad" >"$dir/big2"
  r api call hosts.put @"$dir/big1" >/dev/null; c hosts.put @"$dir/big2"
  big=$(r api call hosts.list | jq -r '.hosts[]|select(.label=="big1").id'); r api call hosts.remove "{\"id\":\"$big\"}" >/dev/null
  for id in $(r api call hosts.list | jq -r '.hosts[].id'); do r api call hosts.remove "{\"id\":\"$id\"}" >/dev/null; done
  norm <"$(store)"
}

# Every client hears hosts_changed with the hash of the new list, and only
# when the list changed.
events() {
  echo "# hosts_changed"
  r events --json >"$dir/events" 2>/dev/null & ev=$!; sleep .4
  put=$(r api call hosts.put '{"host":{"id":"host:0199abcd-1234-7abc-8def-0123456789ab","label":"e","endpoints":["q"]}}' | jq -r .hash)
  r api call hosts.put '{"host":{"id":"host:0199abcd-1234-7abc-8def-0123456789ab","label":"e","endpoints":["q"]}}' >/dev/null
  rm=$(r api call hosts.remove '{"id":"host:0199abcd-1234-7abc-8def-0123456789ab"}' | jq -r .hash)
  r api call hosts.remove '{"id":"host:0199abcd-1234-7abc-8def-0123456789ab"}' >/dev/null
  sleep .4; kill "$ev" 2>/dev/null || :; wait "$ev" 2>/dev/null || :; ev=
  jq -c 'select(.type=="hosts_changed")' "$dir/events" | norm
  [ "$(jq -r 'select(.type=="hosts_changed").payload.hash' "$dir/events" | tr '\n' ' ')" = "$put $rm " ] || { echo "hosts_changed hashes differ from the results" >&2; exit 1; }
}

tailscale_api() {
  echo "# tailscale API"
  r api call server.status | jq -c .tailscale
  c server.tailscale.disable; c server.tailscale.disable '{"x":1}'; c server.tailscale.logout
  c server.tailscale.login; c server.tailscale.rename '{"hostname":"studio"}'; c server.tailscale.rename '{"hostname":"-bad"}'; c server.tailscale.rename '{}'
  c server.tailscale.enable '{"allow_tailnet_members":"no"}'
}

tailscale() {
  echo "# tailscale ($client)"
  run ts off; run ts off --json; run ts logout; run ts logout --json; run ts login; run ts login --json
  run ts rename studio; run ts rename; run ts rename a b; run ts x
  # The pairing code needs Tailscale on; with it off, both name the command
  # that turns it on, for the -S server when one was given.
  if [ "$client" = stock ]; then
    run env XDG_RUNTIME_DIR="$dir/$side" "$rex" --autostart=false server tailscale pair
    run env XDG_RUNTIME_DIR="$dir/$side" "$rex" --autostart=false server tailscale pair --json
  else
    run "$openrex" server tailscale pair; run "$openrex" server tailscale pair --json
  fi
  # As Rex does, -S names a local server for these only by its socket: an
  # http:// endpoint, OPENREX_URL's included, is refused.
  if [ "$client" = stock ]; then run r server tailscale pair; else run "$openrex" -S "unix://$(sock)" server tailscale pair; fi
  run ts pair x
  # Each of these fails before the server is asked to start a node.
  run ts on --advertise-tag rex; run ts on --advertise-tag tag:rex; run ts on --control-url ftp://x; run ts on --control-url https://; run ts on --auth-key-file "$dir/missing"
  r api call server.status | jq -c .tailscale
}

cli() {
  echo "# rex hosts ($client)"
  run h; run h list --json
  run h add studio studio.tail1234.ts.net 192.168.1.20:7297 --icon laptop; run h add attic attic.example.ts.net
  run h; run h list
  h list --json | jq -c '.home|{label,this_machine,reached}'; h list --json | jq -c '[.hosts[]|{from,held,host:(.host|del(.id,.updated_at,.added_from))}],.warnings'
  run h add STUDIO x; run h add STUDIO x y; run h add bad tcp://x; run h add onlylabel; run h add; run h add '' x; run h add ' a' x; run h add e1 ''
  run h add aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa x; run h add pipe npipe://x
  run h edit studio; run h edit studio --label Studio2 --endpoint a.ts.net --endpoint b.ts.net --icon ''; run h edit nosuch --label x
  run h edit studio2 --label ATTIC; run h edit studio2 --label ''; run h edit studio2 --endpoint tcp://x; run h edit studio2 --icon star
  run h; h list --json | jq -c '[.hosts[].host|del(.id,.updated_at,.added_from)]'
  run h remove nosuch; run h remove ATTIC; run h remove; run h remove a b; run h list x; run h x; run h edit
  # Leave only hosts whose check needs no name lookup.
  h remove studio2 >/dev/null
  run h add gone /nonexistent/rex.sock; run h add self "$(self)"
  run h check; run h check SELF gone; run h check nosuch
  h check --json | jq -c '[.hosts[]|{label,status,detail,endpoint}]' | norm
  # A host record's host_id names the machine it was added for. The check
  # says when its address now leads to another one.
  r api call hosts.put "{\"host\":{\"label\":\"moved\",\"endpoints\":[\"$(self)\"],\"host_id\":\"11111111-2222-3333-4444-555555555555\"}}" >/dev/null
  # The endpoints differ in length between clients, so columns are squeezed.
  h check moved 2>&1 | tr -s ' ' | norm; h check moved --json | jq -c '[.hosts[]|{label,status,detail,endpoint}]' | norm
  # A label given to -S names a host. Only the stock client reaches a
  # socket endpoint, so OpenRex's client is checked on its own.
  if [ "$client" = stock ]; then
    echo "-S self ls $(run env XDG_RUNTIME_DIR="$dir/$side" "$rex" --autostart=false --timeout 5s -S self ls | tr '\n' ' ')"
    echo "-S gone ls $(run env XDG_RUNTIME_DIR="$dir/$side" "$rex" --autostart=false --timeout 5s -S gone ls | tr '\n' ' ')"
  else
    [ "$("$openrex" -S self ls)" = "$("$openrex" ls)" ] || { echo "-S self did not reach this server" >&2; exit 1; }
    "$openrex" hosts add dead 127.0.0.1:1 >/dev/null
    run "$openrex" -S dead ls | tr '\n' ' ' >"$dir/dead"
    grep -Eq '^\[4\] Error: host "dead" could not be reached: +127\.0\.0\.1:1: ' "$dir/dead" || { cat "$dir/dead" >&2; exit 1; }
    # Rex's wording: each origin the client tried and the control
    # connection it failed to open there.
    grep -Fq '127.0.0.1:1: https://127.0.0.1:1: connecting to API control: failed to WebSocket dial: failed to send handshake request: Get "https://127.0.0.1:1/api/control": dial tcp 127.0.0.1:1: connect: connection refused; http://127.0.0.1:1: connecting to API control: failed to WebSocket dial: failed to send handshake request: Get "http://127.0.0.1:1/api/control": dial tcp 127.0.0.1:1: connect: connection refused' "$dir/dead" || { cat "$dir/dead" >&2; exit 1; }
    run "$openrex" -S gone ls | tr '\n' ' ' >"$dir/gone"
    grep -Eq '^\[4\] Error: host "gone" could not be reached: +/nonexistent/rex.sock: ' "$dir/gone" || { cat "$dir/gone" >&2; exit 1; }
    grep -Fq '/nonexistent/rex.sock: connecting to API control: failed to WebSocket dial: failed to send handshake request: Get "http://rex/api/control": dial unix /nonexistent/rex.sock: connect: no such file or directory' "$dir/gone" || { cat "$dir/gone" >&2; exit 1; }
  fi
  for l in studio2 gone self dead moved; do h remove "$l" >/dev/null 2>&1 || :; done
}

# Hosts declared with rex.host in init.lua. Both servers read the same file.
lua() { mkdir -p "$dir/config/rex"; cat >"$dir/config/rex/init.lua"; r api call server.config_reload >/dev/null; }
unlua() { rm -f "$dir/config/rex/init.lua"; r api call server.config_reload >/dev/null; for id in $(r api call hosts.list | jq -r '.hosts[]|select(.source==null).id'); do r api call hosts.remove "{\"id\":\"$id\"}" >/dev/null; done; rm -f "$(store)"; }
declared() {
  echo "# rex.host members"
  lua <<'LUA'
rex.host({label = "a1", endpoints = {1, "x"}})
rex.host({label = "a2", endpoints = {"x", true}})
rex.host({label = "a3", endpoints = {"x"}, id = 5})
rex.host({label = "", endpoints = {"x"}})
rex.host({foo = 1, endpoints = {"x"}})
rex.host({zeta = 1, alpha = 2, label = "a6", endpoints = {"x"}})
rex.host({label = "a7", endpoints = {a = "x"}})
rex.host({label = "a8", endpoints = {{"x"}}})
rex.host({label = "a9", id = "host:00000000-0000-0000-0000-000000000000", endpoints = {"x"}})
rex.host({label = "a10", id = "host:6F1C1D4E-2B7A-5C39-8E0F-3A9B7C5D1E2F", endpoints = {"x"}})
rex.host({label = "a11", endpoint = "x"})
rex.host({label = "a12", endpoints = {"x", nil, "y"}})
rex.host({label = "a13", endpoints = {"x"}, icon = ""})
rex.host({label = "a14", endpoints = {"x"}, id = "host:abc"})
rex.host({label = "a15", endpoints = {"x"}, source = "z"})
rex.host()
rex.host({label = "a17", endpoints = {"x"}}, "extra")
rex.host({label = "Ä18", endpoints = {"x"}})
local t = {label = "a19", endpoints = {"x"}}; rex.host(t); rex.host(t)
rex.host({label = 5})
rex.host({label = "b21", id = 5})
rex.host({label = "b22", endpoint = "x", endpoints = {"y"}})
rex.host({label = "b23", endpoint = 5})
rex.host({label = "b24", endpoints = {"x"}, icon = 5, id = "bogus"})
rex.host({label = "b25", endpoints = "x", id = "bogus"})
rex.host({label = "b26", endpoints = {}})
rex.host({label = "b27"})
rex.host({endpoints = {"x"}})
LUA
  r api call server.config_reload | jq -c '[.diagnostics[]|select(.message|startswith("rex.host"))]'
  c hosts.list
  # Declared IDs are the same on every server.
  r api call hosts.list | jq -r '.hosts[]|.id+" "+.label'
  echo "# declared and stored hosts"
  r api call hosts.put '{"host":{"label":"Garage","endpoints":["g.example"]}}' >/dev/null
  lua <<'LUA'
rex.host({label = "studio", endpoints = {"studio.example.ts.net", "192.168.1.20:7297"}, icon = "laptop"})
rex.host({label = "attic", endpoints = {"attic.example.ts.net"}})
rex.host({label = "Cellar", endpoints = {"cellar.example"}})
rex.host({label = "Studio", endpoints = {"dup.example"}})
rex.host({label = "bad ", endpoints = {"x"}})
rex.host({label = "badep", endpoints = {"tcp://x"}})
rex.host({label = "twin", id = "host:0199abcd-1234-7abc-8def-0123456789ab", endpoints = {"t1"}})
rex.host({label = "twin2", id = "host:0199abcd-1234-7abc-8def-0123456789ab", endpoints = {"t2"}})
rex.host({label = "garage", endpoints = {"g2.example"}})
rex.bind("not a key", "session.create")
LUA
  c hosts.list
  S=$(r api call hosts.list | jq -r '.hosts[]|select(.label=="studio").id')
  A=$(r api call hosts.list | jq -r '.hosts[]|select(.label=="attic").id')
  C=$(r api call hosts.list | jq -r '.hosts[]|select(.label=="Cellar").id')
  c hosts.put '{"host":{"label":"STUDIO","endpoints":["q"]}}'
  c hosts.put "{\"host\":{\"id\":\"$S\",\"label\":\"studio\",\"endpoints\":[\"new.example\"],\"source\":\"init.lua:1\"}}"
  c hosts.put "{\"host\":{\"id\":\"$C\",\"label\":\"Cellar\",\"endpoints\":[\"cellar.example\"]}}"
  c hosts.list
  c hosts.remove "{\"id\":\"$A\"}"; c hosts.remove "{\"id\":\"$A\"}"; c hosts.remove "{\"id\":\"$S\"}"
  c hosts.list; norm <"$(store)"
  c hosts.put "{\"host\":{\"id\":\"$A\",\"label\":\"attic\",\"endpoints\":[\"attic.example.ts.net\"]}}"
  norm <"$(store)"; c hosts.list
  echo "# reloads"
  r events --json >"$dir/events" 2>/dev/null & ev=$!; sleep .4
  printf 'rex.host({label = "studio", endpoints = {"studio.example.ts.net"}})\nerror("boom")\n' >"$dir/config/rex/init.lua"
  c server.config_reload; c hosts.list
  printf 'rex.host({label = "loft", endpoints = {"loft.example"}})\n' >"$dir/config/rex/init.lua"
  r api call server.config_reload >/dev/null; c hosts.list
  hash=$(r api call hosts.list | jq -r .hash)
  sleep .4; kill "$ev" 2>/dev/null || :; wait "$ev" 2>/dev/null || :; ev=
  jq -c 'select(.type=="hosts_changed")' "$dir/events" | norm
  [ "$(jq -r 'select(.type=="hosts_changed").payload.hash' "$dir/events" | tail -1)" = "$hash" ] || { echo "hosts_changed after a reload does not carry the list's hash" >&2; exit 1; }
  unlua
}

declared_cli() {
  echo "# rex hosts with declared hosts ($client)"
  lua <<'LUA'
rex.host({label = "studio", endpoints = {"studio.example.ts.net"}, icon = "laptop"})
rex.host({label = "attic", endpoints = {"attic.example"}})
rex.host({label = "cellar", endpoints = {"cellar.example"}})
rex.host({label = "Studio", endpoints = {"dup"}})
rex.host({label = "noep"})
rex.host({label = "pipe", endpoints = {"/nonexistent/declared.sock"}})
LUA
  run h; run h list --json; run h check pipe
  run h remove attic; run h edit studio --label Loft; run h edit cellar --icon x
  run h; h list --json | jq -c '[.hosts[].host|del(.id,.updated_at,.added_from)]'
  run h remove cellar; run h add attic a2.example; run h
  unlua
}

side=ref; client=stock; { api; events; tailscale_api; tailscale; cli; declared; declared_cli; } >"$dir/baseline"
side=ours; client=stock; { api; events; tailscale_api; tailscale; cli; declared; declared_cli; } >"$dir/interop"
diff "$dir/baseline" "$dir/interop"
client=openrex; { tailscale; cli; declared_cli; } >"$dir/native"
side=ref; client=stock; { tailscale; cli; declared_cli; } | sed -E 's/^# (.*)\(stock\)$/# \1(openrex)/; /-S (self|gone) ls/d' >"$dir/expected"
diff "$dir/expected" "$dir/native"
echo 'Host lists, declared hosts, hosts_changed events, the stored file, rex hosts, rex server tailscale and -S host labels matched Rex on both servers and through OpenRex'"'"'s CLI.'
