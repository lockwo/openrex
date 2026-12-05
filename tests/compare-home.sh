#!/bin/sh
# Compare the hidden rex home commands and what the home changes for rex
# hosts between the stock CLI and OpenRex's: home, home --json, home set
# and unset, home.json, REX_HOME, the host ID warning, and the host
# directory with a home other than this machine (FROM, hosts added to the
# home, label conflicts, the saved copy and held changes while the home is
# away and their delivery when it is back, -S labels from the home), and
# host-endpoints.json: the endpoint that last answered for each host, tried
# first by -S and hosts check, kept beside the ssh entries, and the check's
# warning when a host's address leads to another machine. Both
# CLIs run the same scenario against the same pair of reference servers on
# unix sockets: "this machine" at the default socket, and the home. OpenRex's
# CLI then runs it once more against a pair of OpenRex servers, each a host
# of its own with the host ID of its state directory.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-home.XXXXXX)
a= b=
stop() { for pid in "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; a= b=; }
cleanup() { stop; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state" REX_RUNTIME_DIR="$dir/run"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION REX_HOME OPENREX_TOKEN OPENREX_URL
mkdir -p "$dir/run" "$dir/b"; chmod 700 "$dir/run" "$dir/b"
A="unix://$dir/run/server.sock" B="unix://$dir/b/b.sock"

wait_sock() { for i in $(seq 1 200); do [ -S "$1" ] && return 0; sleep .05; done; echo "no server at $1" >&2; exit 1; }
start_a() { $server --listen "$A" --restore=false --state-dir "$dir/a-state" >>"$dir/a.log" 2>&1 & a=$!; wait_sock "$dir/run/server.sock"; }
start_b() { $server --listen "$B" --restore=false --state-dir "$dir/b-state" >>"$dir/b.log" 2>&1 & b=$!; wait_sock "$dir/b/b.sock"; }
stop_a() { kill "$a"; wait "$a" 2>/dev/null || :; a=; }
stop_b() { kill "$b"; wait "$b" 2>/dev/null || :; b=; }
# Each client starts from fresh servers and no state of its own.
fresh() {
  stop; rm -rf "$dir/a-state" "$dir/b-state" "$dir/state" "$dir/config"; mkdir -p "$dir/config/rex"
  start_a; start_b
  ha=$("$rex" --autostart=false -S "$A" api call server.status | jq -r .host_id)
  hb=$("$rex" --autostart=false -S "$B" api call server.status | jq -r .host_id)
}

# $client selects the CLI under test. Fixtures are made with the stock CLI.
cli() { if [ "$client" = stock ]; then "$rex" --timeout 5s "$@"; else "$openrex" --timeout 5s "$@"; fi; }
withenv() { _v=$1; shift; (export "$_v"; "$@"); }
fix() { "$rex" --autostart=false -S "$1" api call "$2" "$3" >/dev/null; }
state() { if [ "$client" = stock ]; then echo "$dir/state/rex"; else echo "$dir/config/openrex/state"; fi; }
# Server and host IDs, times, hashes, process IDs and temporary paths
# differ between runs. OpenRex names itself where Rex names itself.
norm() {
  sed -E "s#$(state)#STATE#g; s#$dir#DIR#g; s/$ha/HOST-A/g; s/$hb/HOST-B/g; s/$(echo "$ha" | cut -c1-8)…/HOST-A…/g; s/$(echo "$hb" | cut -c1-8)…/HOST-B…/g;
    s/host:[0-9a-f-]{36}/host:ID/g; s/\"(updated_at|seen|copy_time)\": ?\"[^\"]*\"/\"\1\":T/g; s/\"added_from\": ?\"[^\"]*\"/\"added_from\":A/g; s/[0-9a-f]{64}/HASH/g;
    s/\"pid\": [0-9]+/\"pid\": N/; s/as of [0-9]+s ago/as of Ns ago/; s/openrex/rex/g; s/OpenRex/Rex/g"
}
run() { set +e; "$@" >"$dir/out" 2>"$dir/err"; s=$?; set -e; printf '[%s] %s\n' "$s" "$(cat "$dir/out" "$dir/err" | norm)"; }
show() { if [ -d "$1" ]; then printf "%s %s\n" "$(ls -ld "$1" | cut -c1-10)" "$(echo "$1" | norm)"; elif [ -e "$1" ]; then printf "%s %s\n" "$(ls -ld "$1" | cut -c1-10)" "$(echo "$1" | norm)"; norm <"$1"; else echo "no $(echo "$1" | norm)"; fi; }
homes() { (cd "$(state)" 2>/dev/null && find homes -type f 2>/dev/null | sort | norm) || :; }

scenario() {
  echo "# help"
  run cli home --help; run cli home set --help; run cli home unset --help
  cli --help | grep -w home || echo "home is hidden"
  echo "# grammar"
  run cli home x; run cli home --json extra; run cli home unset x; run cli home set; run cli home set a b
  for e in tcp://x 'bad host' '' unix:// unix:relative http:// 'x y:1' 'a%b'; do run cli home set "$e"; done
  run withenv REX_HOME=x cli home set tcp://x
  echo "# no home"
  run cli home; run cli home --json; run cli -S nosuch home; run withenv REX_SERVER="$B" cli home
  run cli home unset; show "$(state)/home.json"
  echo "# unreachable"
  run cli home set "unix://$dir/nope.sock"; run cli home set "unix://$dir/nope.sock" --label z; show "$(state)/home.json"
  echo "# set"
  run cli home set "$B"; show "$(state)/home.json"; run cli home; run cli home --json
  run cli home set "$dir/b/b.sock"; show "$(state)/home.json"
  run cli home set "$B" --label 'a label longer than the column of thirty-four'; run cli home
  run cli home set "$B" --label ''; show "$(state)/home.json"
  run cli -S "$A" home set "$B" --label studio; run cli home

  echo "# hosts with a home"
  fix "$A" hosts.put '{"host":{"label":"loc","endpoints":["/nonexistent/loc.sock"]}}'
  fix "$A" hosts.put '{"host":{"label":"Shared","endpoints":["/nonexistent/a.sock"]}}'
  fix "$B" hosts.put '{"host":{"label":"shared","endpoints":["/nonexistent/b.sock"]}}'
  fix "$B" hosts.put "{\"host\":{\"label\":\"viab\",\"endpoints\":[\"$A\"]}}"
  fix "$B" hosts.put '{"host":{"label":"h2","endpoints":["/nonexistent/h2.sock"]}}'
  fix "$B" hosts.put '{"host":{"label":"h4","endpoints":["/nonexistent/h4.sock"]}}'
  run cli hosts; run cli hosts list --json
  run cli hosts add h1 /nonexistent/h1.sock --icon star; run cli hosts add SHARED x; run cli hosts add LOC x; run cli hosts add H2 x
  run cli hosts edit h1 --icon moon; run cli hosts edit shared --icon sun; run cli hosts edit h1 --label LOC; run cli hosts edit loc --label H1
  run cli hosts; run cli hosts check; run cli hosts check --json
  run cli hosts remove h1; run cli hosts remove nosuch
  run "$rex" --autostart=false -S "$B" api call hosts.list
  run "$rex" --autostart=false -S "$A" api call hosts.list
  homes; show "$(state)/homes/$hb/hosts/everywhere.json"
  echo "# -S label from the home"
  run cli --autostart=false -S viab ls; run cli --autostart=false -S VIAB ls
  echo "# diagnostics"
  echo 'rex.host({label = "bad ", endpoints = {"x"}})' >"$dir/config/rex/init.lua"
  fix "$A" server.config_reload '{}'; fix "$B" server.config_reload '{}'
  run cli hosts; run cli hosts list --json
  rm "$dir/config/rex/init.lua"; fix "$A" server.config_reload '{}'; fix "$B" server.config_reload '{}'

  echo "# home away"
  stop_b
  run cli home; run cli home --json
  run cli hosts; run cli hosts list --json
  run cli hosts add h3 /nonexistent/h3.sock; run cli hosts add conf /nonexistent/c.sock; run cli hosts add H3 x
  run cli hosts edit h2 --label h2b; run cli hosts edit h3 --icon star; run cli hosts remove h4; run cli hosts remove conf
  run cli hosts add conf /nonexistent/c.sock; run cli hosts edit loc --icon x
  run cli hosts; run cli hosts list --json; run cli hosts check
  homes; show "$(state)/homes/$hb/hosts/everywhere.waiting.json"
  run cli --autostart=false -S viab ls
  echo "# delivery"
  start_b
  fix "$B" hosts.put '{"host":{"label":"CONF","endpoints":["/nonexistent/conflict.sock"]}}'
  run cli hosts; run cli hosts
  homes; show "$(state)/homes/$hb/hosts/everywhere.json"
  run "$rex" --autostart=false -S "$B" api call hosts.list
  echo "# held changes after the copy is gone"
  stop_b; rm -rf "$(state)/homes"
  run cli hosts; run cli hosts add q /nonexistent/q.sock; run cli hosts; run cli hosts list --json
  run cli hosts edit q --icon x; run cli hosts remove q; run cli hosts; homes
  printf '{bad' >"$(state)/homes/$hb/hosts/everywhere.waiting.json"
  run cli hosts; run cli hosts add z x
  rm -rf "$(state)/homes"
  start_b

  echo "# another machine at the address"
  cp "$(state)/home.json" "$dir/saved"
  sed -i.bak "s/$hb/11111111-2222-3333-4444-555555555555/" "$(state)/home.json"
  run cli home; run cli home --json; run cli hosts; homes
  cp "$dir/saved" "$(state)/home.json"

  echo "# broken home.json"
  for content in '{"version":2,"endpoint":"x"}' '{bad' '' '[]' 'null' '{"version":1}' '{"version":"1"}' '{"version":1,"endpoint":"tcp://x"}' \
    "{\"version\":1,\"endpoint\":\"$B\"}" "{\"version\":1,\"endpoint\":\"$B\",\"label\":\"L\",\"host_id\":\"\",\"extra\":5}"; do
    printf '%s' "$content" >"$(state)/home.json"
    run cli home; run cli home --json; run cli hosts
  done
  rm "$(state)/home.json"; mkdir "$(state)/home.json"; run cli home; run cli home unset; show "$(state)/home.json"
  rm -rf "$(state)/homes"

  echo "# REX_HOME"
  run withenv REX_HOME="$B" cli home; run withenv REX_HOME="$B" cli home --json
  run withenv REX_HOME="$B" cli home set "$B"; run withenv REX_HOME="$B" cli home unset
  run withenv REX_HOME=tcp://x cli home; run withenv REX_HOME=tcp://x cli hosts; run withenv REX_HOME=tcp://x cli ls
  run withenv REX_HOME="unix://$dir/nope.sock" cli home; run withenv REX_HOME="unix://$dir/nope.sock" cli home --json; run withenv REX_HOME="unix://$dir/nope.sock" cli hosts
  run withenv REX_HOME="$B" cli hosts add viaenv /nonexistent/v.sock; run withenv REX_HOME="$B" cli hosts; homes
  run withenv REX_HOME= cli home

  echo "# this machine unreachable"
  stop_a
  run cli --autostart=false hosts; run cli --autostart=false hosts list --json; run cli --autostart=false hosts add q2 x; run cli --autostart=false home
  run cli home unset
  run cli --autostart=false hosts; run cli --autostart=false home; run cli --autostart=false home --json
  start_a

  echo "# home is this machine's server"
  run cli home set "$A"; run cli hosts; run cli hosts add mine /nonexistent/m.sock; run cli hosts; run cli hosts list --json
  run cli home unset; run cli home unset; run cli home; run cli hosts; show "$(state)/home.json"

  echo "# endpoint history"
  ep="$(state)/host-endpoints.json"
  mkdir -p "$(state)"; printf '{"version":1,"hosts":{},"ssh_sockets":{"me@box":"/tmp/box.sock"},"ssh_stdio_hosts":{"me@box":true}}' >"$ep"
  fix "$A" hosts.put "{\"host\":{\"label\":\"multi\",\"endpoints\":[\"/nonexistent/x.sock\",\"$B\",\"$A\"]}}"
  run cli --autostart=false -S multi ls; show "$ep"
  run cli hosts check multi; run cli hosts check multi --json; show "$ep"
  stop_b
  run cli hosts check multi --json; show "$ep"
  run cli --autostart=false -S multi ls; show "$ep"
  start_b
  run cli hosts check multi --json; run cli --autostart=false -S multi ls; show "$ep"
  echo "# another machine behind a host's address"
  fix "$A" hosts.put "{\"host\":{\"label\":\"moved\",\"endpoints\":[\"$B\"],\"host_id\":\"11111111-2222-3333-4444-555555555555\"}}"
  fix "$A" hosts.put "{\"host\":{\"label\":\"same\",\"endpoints\":[\"$B\"],\"host_id\":\"$hb\"}}"
  run cli hosts check moved same; run cli hosts check moved same --json; run cli --autostart=false -S moved ls
  jq -c '[.hosts[]]|sort' "$ep" | norm
  printf '{bad' >"$ep"; run cli --autostart=false -S multi ls; show "$ep"
  printf '{"version":2,"hosts":{}}' >"$ep"; run cli --autostart=false -S multi ls; show "$ep"
  rm "$ep"; run cli hosts check multi; show "$ep"
}

server="$rex server run"
client=stock; fresh; scenario >"$dir/baseline"
client=openrex; fresh; scenario >"$dir/native"
diff "$dir/baseline" "$dir/native"
server="$openrex server run --http-listen 127.0.0.1:0"
client=openrex; fresh; scenario >"$dir/interop"
diff "$dir/baseline" "$dir/interop"
echo "rex home, home.json, REX_HOME and the host directory with a home matched Rex through OpenRex's CLI, on Rex's servers and on OpenRex's."
