#!/bin/sh
# Compare rex forward (fwd) between the reference Rex server and OpenRex:
# the stock CLI against Rex, the stock CLI against OpenRex, and openrex
# against OpenRex. Each run has its own server and directories, set up
# identically. TCP servers and Unix sockets on both ends (tests/fwdprobe.py)
# carry a megabyte each way through -L and -R forwards, port and socket, and
# the script records every command's output and exit status, what came back
# through each forward, the tunnel blocks' events and info, and every way a
# forward fails: ports and sockets in use, files in the way, relative or
# overlong paths, bind addresses, targets that refuse, bad tunnel options,
# orphans, ls and close in every form, forward open on a terminal's port,
# and the SSH agent a server starts with, a forward replaces and gives back.
# Forwards only listen on and connect to loopback addresses and sockets in
# the temporary directory.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
rex=$(cd "$(dirname "$rex")" && pwd)/$(basename "$rex"); openrex=$(cd "$(dirname "$openrex")" && pwd)/$(basename "$openrex")
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d /tmp/openrex-forward.XXXXXX); chmod 700 "$dir"
pids=
cleanup() {
  for pid in $pids; do kill "$pid" 2>/dev/null || :; done
  for pid in $pids; do wait "$pid" 2>/dev/null || :; done
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_TOKEN OPENREX_URL BROWSER SSH_AUTH_SOCK
export SHELL=/bin/sh
. "$here/isolate-shell.sh"; isolate_shell "$dir"
probe() { python3 "$here/fwdprobe.py" "$@"; }
host=$(hostname | cut -d. -f1)
# A server path starting with ~ is in the home directory of the account,
# whatever HOME says.
account_home=$(eval echo "~$(id -un)")

# Each run's directory has a name of the same length, so that paths and
# their lengths read the same in every run.
start() {
  D=$dir/$(printf %s "$run" | cut -c1-3); mkdir -p "$D/home" "$D/local" "$D/run"; chmod 700 "$D" "$D/run"
  printf 'not a socket\n' >"$D/file"
  # A browser that only records what it was asked to open.
  printf '#!/bin/sh\nprintf "%%s\\n" "$*" >>"%s/browsed"\n' "$D" >"$D/browser"; chmod +x "$D/browser"
  port=; ambient=; busy=none; serve
}
# serve starts the run's server, with SSH_AUTH_SOCK set to $ambient if it
# is set.
serve() {
  rm -f "$D/sock"; : >"$D/server.log"
  if [ "$run" = ref ]; then
    (cd "$D/home"; [ -z "$ambient" ] || export SSH_AUTH_SOCK="$ambient"
    HOME="$D/home" XDG_RUNTIME_DIR="$D/run" exec "$rex" server run --listen "unix://$D/sock" --restore=false --state-dir "$D/state") >"$D/server.log" 2>&1 & server_pid=$!
  else
    (cd "$D/home"; [ -z "$ambient" ] || export SSH_AUTH_SOCK="$ambient"
    HOME="$D/home" XDG_RUNTIME_DIR="$D/run" exec "$openrex" server run --listen "unix://$D/sock" --http-listen "${port:-127.0.0.1:0}" --restore=false --state-dir "$D/state") >"$D/server.log" 2>&1 & server_pid=$!
  fi
  pids="$pids $server_pid"
  url=
  for i in $(seq 1 200); do
    url=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$D/server.log")
    [ -S "$D/sock" ] && { [ "$run" = ref ] || [ -n "$url" ]; } && break; sleep .05
  done
  [ -S "$D/sock" ] || { cat "$D/server.log" >&2; exit 1; }
  port=${url#http://}
}
stop_server() { kill -TERM "$server_pid"; wait "$server_pid" 2>/dev/null || :; }
# s sets up through the stock CLI; c runs the CLI under test from the run's
# working directory, with the server's home as its own.
s() { (cd "$D/local" && HOME="$D/home" "$rex" --autostart=false --timeout 5s -S "unix://$D/sock" "$@" </dev/null >/dev/null); }
c() {
  (cd "$D/local"; export HOME="$D/home"
  if [ "$run" = openrex ]; then export OPENREX_URL="$url"; exec "$openrex" "$@"; fi
  exec "$rex" --autostart=false --timeout 5s -S "unix://$D/sock" "$@")
}
# IDs, ports, times and this machine's name differ by construction, and
# OpenRex names itself where Rex says rex.
norm() {
  sed -E -e "s#$D#D#g; s#$account_home/#ACCOUNT-HOME/#g; s#\"$account_home\"#\"ACCOUNT-HOME\"#g; s#$url#SERVER#g; s#unix://D/sock#SERVER#g" \
    -e 's/(session|window|block|client|layer):[0-9a-f-]{36}/\1:ID/g' \
    -e 's/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/UUID/g' \
    -e 's/(^|[^0-9A-Za-z])[0-9a-f]{6}([^0-9A-Za-z]|$)/\1SHORT\2/g' \
    -e 's#/rex/agent/[0-9a-f]{8}/([tfs])-[0-9a-f]{12}#/rex/agent/DIR/\1-ID#g' \
    -e 's/conn:[A-Z2-7]{26}/conn:REF/g; s/control-[0-9]+/control-N/g; s/127\.0\.0\.1:[0-9]+/127.0.0.1:PORT/g; s/localhost:[0-9]+/localhost:PORT/g; s/0\.0\.0\.0:[0-9]+/0.0.0.0:PORT/g; s/\[::1?\]:[0-9]+/[::]:PORT/g' \
    -e 's#^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9:]{8} #TIME #' \
    -e "s/$host/HOST/g; s/OpenRex/Rex/g; s/openrex/rex/g; s/-p ${busy##*:} /-p BUSY /" -e 's/   +/  /g'
}
t() {
  st=0
  c "$@" </dev/null >"$D/out" 2>"$D/err" || st=$?
  printf '$ %s\n' "$*" | norm
  for f in out err; do printf -- '-- %s\n' "$f"; norm <"$D/$f"; done
  printf -- '-- exit %s\n' "$st"
}
# bg starts a long-running command, with the variable assignment in $fenv
# if it is set; stop ends it with SIGTERM and records how it ended.
fenv=
bg() {
  name=$1; shift
  (cd "$D/local"; export HOME="$D/home"; [ -z "$fenv" ] || export "$fenv"
  if [ "$run" = openrex ]; then export OPENREX_URL="$url"; exec "$openrex" "$@"; fi
  exec "$rex" --autostart=false --timeout 5s -S "unix://$D/sock" "$@") </dev/null >"$D/$name.out" 2>"$D/$name.err" &
  eval "${name}_pid=\$!"
}
# await waits for COUNT lines matching PATTERN in FILE, which bg may not
# have created yet.
await() { for i in $(seq 1 200); do n=$(grep -c "$2" "$D/$1" 2>/dev/null) || :; [ "${n:-0}" -ge "$3" ] && return; sleep .05; done; echo "timed out waiting for $2 in $1"; }
stop() {
  eval "pid=\$${1}_pid"; kill -TERM "$pid" 2>/dev/null || :; st=0; wait "$pid" || st=$?
  ended "$1"
}
# ends records how a command that should stop by itself ended, stopping it
# if it is still running after five seconds.
ends() {
  eval "pid=\$${1}_pid"
  for i in $(seq 1 100); do kill -0 "$pid" 2>/dev/null || break; sleep .05; done
  if kill -0 "$pid" 2>/dev/null; then echo "-- $1 still running"; kill -TERM "$pid"; fi
  st=0; wait "$pid" || st=$?; ended "$1"
}
# A relay on this side ends with an error or not as the server's end and
# this one race to close, so those endings are left out. When the server
# cuts a stream that a relay is reading, Rex's stream marks itself ended
# just before the failed read returns, and Rex's relay takes whichever of
# its end watch and its copy gets there first: "stream ended" now and then
# instead of the copy's "stream to connection", with the same cause.
ended() {
  printf -- '-- %s stdout\n' "$1"; norm <"$D/$1.out"; printf -- '-- %s stderr\n' "$1"
  norm <"$D/$1.err" | grep -v 'relay ended listen=.* err="' |
    sed -E 's/streamrelay: stream to connection: [a-z]+ [a-z]+ [^ ]*: (API data connection)/streamrelay: stream ended: \1/g' | sort
  printf -- '-- %s exit %s\n' "$1" "$st"
}
# fails runs a forward that is expected to fail at once; one that starts
# instead is stopped and recorded.
fails() {
  bg fail "$@"
  for i in $(seq 1 100); do kill -0 "$fail_pid" 2>/dev/null || break; sleep .05; done
  printf '$ %s\n' "$*" | norm; stop fail
}
listen() { grep "INFO  forwarding .*$2" "$D/$1.err" | sed 's/.*listen=\([^ ]*\).*/\1/' | head -1; }
# ls shows the forwards of a session with what each lists.
fls() { t forward ls -s "$1" --short=false; }
# server starts a TCP or Unix socket server that writes TAG first.
server() { name=$1; shift; python3 "$here/fwdprobe.py" serve "$@" >"$D/$name.addr" & pids="$pids $!"; await "$name.addr" . 1; }

errors() {
  echo "## forwards that cannot start"
  # A port something already listens on, here and on the server (the same
  # machine here), and the socket of a running server.
  server busy 127.0.0.1:0 busy; busy=$(cat "$D/busy.addr")
  server inuse "$D/inuse.sock" inuse
  fails forward new -L "$busy:$ea"; fails forward new -R "$busy:$ea"
  fails forward new -L "$D/inuse.sock:$ea"; fails forward new -R "$D/inuse.sock:$ea"
  # Files in the way, relative and overlong socket paths, bind addresses.
  fails forward new -L "$D/file:$ea"; fails forward new -R "$D/file:$ea"
  fails forward new -R "rel/x.sock:$ea"; fails forward new -R "nothost:0:$ea"; fails forward new -L "nothost:0:$ea"
  fails forward new -R "::1:0:$ea"; fails forward new -L "256.1.1.1:0:$ea"; fails forward new -R "0:$ea" -R "nothost:0:$ea"
  long=$D/$(printf '%0120d' 0).sock
  fails forward new -L "$long:$ea"; fails forward new -R "$long:$ea"
  fails forward new -L "0:$D/x:y"; fails forward new -L "0:a:b:c"; fails forward new -R "0:host:0"
  fails fwd new -L "0:$ea" -s Nope; fails forward new -L "$busy:$ea" -R "0:$ea"
  echo "-- how a forward is read"
  for spec in 8080 "[::1:0:h:1" 0:::1:1 0:host: 0::1 65536:h:1 +1:h:1 " 1:h:1" 0x10:h:1 a:b:c:d:e "$D/x2.sock" "$D/x3.sock:0" \
      0:rel/s.sock rel/s.sock:h:1 "[fe80::1%lo0]:0:h:1" LOCALHOST:0:h:1 "" : :: 0:h:1: 1.2.3:0:h:1 0:/a:b "[127.0.0.1]:0:h:0"; do
    st=0; c forward new -L "$spec" -R "$spec" </dev/null >"$D/out" 2>"$D/err" || st=$?
    printf '%s => [%s] %s\n' "$spec" "$st" "$(head -1 "$D/err")" | norm
  done
  [ -e "$D/file" ] && echo "file kept"; [ -S "$D/inuse.sock" ] && echo "socket in use kept"
  t forward ls -A
}

data() {
  echo "## a megabyte each way through every kind of forward"
  s new Fwd --shell=none -- /bin/cat
  server tcp 127.0.0.1:0 tcp:; tcp=$(cat "$D/tcp.addr")
  server unix "$D/target.sock" unix:
  server greet 127.0.0.1:0 hello greet; greet=$(cat "$D/greet.addr")
  server closed 127.0.0.1:0 x; closed=$(cat "$D/closed.addr"); kill "$!"; wait "$!" 2>/dev/null || :
  bg fwd forward new -v -s Fwd -L "0:$tcp" -R "0:$tcp" -L "$D/l.sock:$D/target.sock" -R "$D/r.sock:$tcp" \
    -L "localhost:0:$D/target.sock" -R "[::1]:0:$D/target.sock" -R "$D/deep/er/r2.sock:$greet" -L "0:$greet" \
    -L "0:$closed" -R "0:$closed" -L "0:$D/missing.sock" -R "$D/r3.sock:$D/missing.sock" -L "[127.0.0.1]:0:[127.0.0.1]:${tcp##*:}"
  await fwd.err 'INFO  forwarding' 13
  ls -l "$D/l.sock" "$D/r.sock" "$D/deep/er/r2.sock" | cut -c1-10; ls -ld "$D/deep" "$D/deep/er" | cut -c1-10
  for spec in "to=$tcp via" "on=.* to=$tcp" "to=$D/target.sock via" "listen=$D/r.sock" "listen=127.0.0.1:.* to=$D/target.sock" "listen=\\[::1\\].* to=$D/target.sock"; do
    printf -- '-- %s\n' "$spec" | norm
    for size in 0 1 1048576; do probe send "$(listen fwd "$spec")" "$size"; done
  done
  echo "-- many at once"
  to=$(listen fwd "to=$tcp via")
  many=; for i in 1 2 3 4 5 6; do probe send "$to" 65536 >"$D/many.$i" & many="$many $!"; done; wait $many
  cat "$D/many."*
  echo "-- a target that writes first and closes"
  # The client sends nothing: input the target never reads would make its
  # close a reset or not, by timing, on either server.
  probe send "$D/deep/er/r2.sock" 0; probe send "$(listen fwd "to=$greet via")" 0
  echo "-- targets that refuse"
  for spec in "to=$closed via" "on=.* to=$closed" "to=$D/missing.sock" "listen=$D/r3.sock"; do
    printf -- '-- %s\n' "$spec" | norm; probe send "$(listen fwd "$spec")" 5
  done
  echo "-- a held connection counts"
  # conns waits up to 5 s until the session's forwards relay N connections
  # in all: a relay finishes a moment after its client sees the end, and
  # one that never finishes still shows in the listings.
  conns() { for i in $(seq 1 100); do [ "$(c forward ls -s Fwd --json | jq '[.forwards[].connections]|add')" = "$1" ] && return; sleep .05; done; }
  conns 0
  probe hold "$(listen fwd "to=$tcp via")" 2 & held=$!; probe hold "$D/r.sock" 2 & held2=$!; conns 2
  fls Fwd; c forward ls -s Fwd --json | jq -c '[.forwards[]|{direction,connections,listen:(.listen|test("sock$"))}]'
  wait "$held" "$held2"; conns 0; fls Fwd
  for b in $(c forward ls -s Fwd -q --short=false); do
    c block call -s Fwd -b "$b" info | jq -c '{flavor, connections, a:(.address//""|test(".")), t:(.target//""|test("."))}'
  done
  stop fwd
  for f in l.sock r.sock deep/er/r2.sock r3.sock; do [ -e "$D/$f" ] && echo "$f left" || echo "$f removed"; done
  t forward ls -s Fwd
}

events() {
  echo "## a tunnel block's events"
  bg ev events -s Fwd --json; sleep .5
  bg one forward new -s Fwd -R "0:$tcp"; for i in $(seq 1 100); do [ -n "$(c forward ls -s Fwd -q)" ] && break; sleep .05; done
  b=$(c forward ls -s Fwd -q --short=false)
  a=$(c block call -s Fwd -b "$b" info | jq -r .address); probe send "$a" 3
  stop one; sleep .5; kill "$ev_pid"; wait "$ev_pid" 2>/dev/null || :
  jq -c 'select(.type=="session_event") | .payload.event | {type, name: .payload.name, payload: (.payload.payload // {} | with_entries(.value |= (if type=="string" then (if test("^conn:") then "REF" elif test("^client:") then "CLIENT" elif test("127.0.0.1") then "PEER" else . end) else . end)))}' "$D/ev.out" |
    grep -v -e process_changed -e '"type":"client_' | norm
}

api() {
  echo "## tunnel blocks made through the API"
  nb() { st=0; c api call -s Fwd session.new_block "$1" >"$D/out" 2>"$D/err" || st=$?; printf '[%s] ' "$st"; norm <"$D/out" | jq -c 'del(.block.revision)? // .' 2>/dev/null || norm <"$D/out"; norm <"$D/err"; }
  L=com.superlogical.tunnel.listen; DL=com.superlogical.tunnel.dial
  long=$D/$(printf '%0120d' 0).sock
  for o in '{"bogus":1}' '{"path":"rel"}' '{"path":"/x","host":"a","port":1}' '{"host":"a"}' '{"host":"a","port":70000}' '{"port":1}' \
      "{\"path\":\"$D/file\"}" '{"address":"nope"}' '{"address":"127.0.0.1","port":70000}' '{"path":"/x","port":0}' \
      '{"ssh_agent":true,"port":1}' "{\"address\":\"127.0.0.1\",\"port\":${busy##*:}}" "{\"path\":\"$D/inuse.sock\"}" \
      "{\"client_target\":\"$(printf '%0256d' 0)\"}" "{\"client_address\":\"$(printf '%0256d' 0)\",\"host\":\"a\",\"port\":1}" '"str"' '[]' \
      "{\"path\":\"$long\"}" '{"path":"/a\u0000b"}' '{"path":"~x"}' '{"path":"","host":"","port":0}' '{"address":"fe80::1%lo0"}' \
      '{"address":"127.0.0.1%lo0"}' '{"address":"[::1]"}' '{"address":"localhost"}' "{\"path\":\"$D/p.sock\",\"address\":\"127.0.0.1\"}" \
      "{\"path\":\"$D/p.sock\",\"port\":5}" '{"ssh_agent":true,"address":"x"}' '{"port":-1}' '{"port":1.5}' '{"port":"5"}' '{"path":5}' \
      "{\"path\":\"$D/file/under.sock\"}"; do
    for f in $L $DL; do printf '%s %s ' "${f##*.}" "$o" | sed "s/:${busy##*:}}/:BUSY}/" | norm | cut -c1-80; nb "{\"flavor\":\"$f\",\"options\":$o}"; done
  done
  for o in '{"address":"127.0.0.1"}' '{"path":"~/api.sock"}' '{"path":"~"}' '{"path":"/a/../b//c/"}' '{"address":"::1","port":0}' \
      '{"host":"h","port":1,"client_address":"here"}' '{"host":"::1","port":5}' '{"host":"a:b","port":5}' "{\"path\":\"$D/target.sock\"}" \
      "{\"path\":\"$D/new/dir/n.sock\",\"client_target\":\"there\"}" '{"address":"0.0.0.0","client_target":""}' '{"ssh_agent":false,"address":null}'; do
    for f in $L $DL; do
      # A listen on ~ would be in the account's real home: only dial there.
      case "$f$o" in "$L"*'"~'*) continue ;; esac
      st=0; b=$(c api call -s Fwd session.new_block "{\"flavor\":\"$f\",\"options\":$o}" 2>"$D/err" | jq -r .block_id) || st=$?
      printf '%s %s [%s] ' "${f##*.}" "$o" "$st" | norm; norm <"$D/err" | tr -d '\n'
      [ -z "$b" ] || [ "$b" = null ] || { c block call -s Fwd -b "$b" info | norm | jq -c 'if .address then .address |= sub(":[0-9]+$"; ":PORT") else . end'; s block close -s Fwd "$b"; }
      echo
    done
  done
  ls -ld "$D/new" "$D/new/dir" | cut -c1-10; [ -e "$D/new/dir/n.sock" ] && echo "n.sock left" || echo "n.sock removed"
  t fwd ls -s Fwd
}

lists() {
  echo "## ls and close"
  s new Other --shell=none -- /bin/cat
  bg a forward new -v -s Fwd -L "0:$tcp" -R "$D/ra.sock:$tcp"; await a.err 'INFO  forwarding' 2
  bg b fwd new -v -s Other -R "0:$tcp"; await b.err 'INFO  forwarding' 1
  bg k forward new -v -s Fwd -L "$D/lk.sock:$tcp" -R "$D/rk.sock:$tcp"; await k.err 'INFO  forwarding' 2
  eval kill -KILL "\$k_pid"; wait "$k_pid" 2>/dev/null || :
  t forward ls -A; t fwd list -A --short=false; t forward ls -A -q; t forward ls -s Other --json
  t forward ls -s Fwd
  echo "-- an orphan that listens on the server ends every connection"
  probe send "$D/rk.sock" 5; [ -S "$D/lk.sock" ] && echo "lk.sock left by the killed run"
  t forward close -s Fwd --orphaned; t forward ls -A
  t forward close -s Other; t forward close nope; t forward close -s Nope --all
  term=$(c block ls -s Fwd -q --short=false | head -1); t forward close -s Fwd "$term"; t block ls -s Fwd
  first=$(c forward ls -s Fwd -q --short=false | head -1); t fwd close -s Fwd "$first" "$first"
  await a.err 'was closed' 1; t forward ls -A
  t forward close -s Other --all; ends b
  t forward close -s Fwd --all --orphaned; t forward ls -A; t forward close -s Fwd --all; ends a
  t forward ls -A; t forward close --orphaned; t forward close --all
}

opens() {
  echo "## forward open on a terminal's port"
  s new Web -- /bin/sh; web=$(c block ls -s Web -q --short=false)
  t forward open --url-only -s Web "$web"; t forward open --url-only nope
  # A program in the terminal listens on a port; the shell remembers its
  # process to stop it.
  serve_in() { s send -s "$1" "python3 \"$here/fwdprobe.py\" serve 127.0.0.1:0 $2 >\"$D/$2.addr\" & echo \$! >>\"$D/web.pids\""; s send-key -s "$1" enter; await "$2.addr" 127 1; }
  serve_in Web web; sleep 1.5
  bg o forward open --url-only "$web"; await o.out http 1
  probe send "$(sed -n 's#http://##p' "$D/o.out" | sed 's#/.*##')" 3; stop o
  fenv="BROWSER=false:$D/browser %s"; bg o forward open --port 0 "$web"; await o.out http 1; sleep .5; stop o
  sed 's#:[0-9]*$#:PORT#' "$D/browsed" 2>/dev/null || echo "nothing browsed"; rm -f "$D/browsed"
  # The browser starts after the URL prints, sometimes more than 0.5 s later
  # under load: wait for it rather than for a fixed time.
  fenv="BROWSER=$D/browser"; bg o forward open -s Work "http://$tcp/x?y=1"; await o.out http 1
  for i in $(seq 1 100); do [ -s "$D/browsed" ] && break; sleep .05; done; stop o; fenv=
  sed 's#localhost:[0-9]*/#localhost:PORT/#' "$D/browsed" 2>/dev/null || echo "nothing browsed"; rm -f "$D/browsed"
  serve_in Web web2; sleep 1.5
  fails forward open --url-only "$web"
  s kill Web; kill $(cat "$D/web.pids") 2>/dev/null || :
  echo "## forward share"
  # On every interface the host is the server's as the CLI reached it:
  # localhost for Rex's socket, 127.0.0.1 for OpenRex's HTTP address.
  bg sh forward share -s Work --bind '*' "$tcp"; await sh.out . 1; stop sh >"$D/sh.txt"; sed 's/^127\.0\.0\.1:PORT$/localhost:PORT/' "$D/sh.txt"
  t forward share -s Work --bind nope "$tcp"; t forward open -s Work --bind '[fe80::1%lo0]' "$tcp"
  bg sh forward share -s Work -p 0 "https://$tcp/z"; await sh.out . 1; stop sh
  t forward share -s Work -p "${busy##*:}" "$tcp"; t forward open -s Work -p "${busy##*:}" "$tcp"
}

agent() {
  echo "## the SSH agent: the server's own, a forwarded one, and the newest forward wins"
  s kill Fwd Other
  server amb "$D/ambient.sock" ambient:; server fwdagent "$D/agent.sock" forwarded:; server second "$D/agent2.sock" second:
  stop_server; ambient=$D/ambient.sock; serve
  s new A --shell=none -- /bin/cat
  ask() { s run -s A --wait --shell=none -- /bin/sh -c "python3 \"$here/fwdprobe.py\" send \"\$SSH_AUTH_SOCK\" 4 >\"$D/agent.reply\" 2>&1; case \"\$SSH_AUTH_SOCK\" in */t-*) echo own >>\"$D/agent.reply\";; esac"; norm <"$D/agent.reply"; }
  ask
  fenv="SSH_AUTH_SOCK=$D/agent.sock"; bg ag forward ssh-agent -v -s A; fenv=; await ag.err 'INFO  forwarding' 1
  ask; t forward ls -s A
  bg ag2 forward ssh-agent -v -s A --agent "$D/agent2.sock"; await ag2.err 'INFO  forwarding' 1
  ends ag; ask
  t forward ls -s A; stop ag2; ask; t forward ls -s A
  fenv="SSH_AUTH_SOCK=$D/nothing.sock"; bg ag3 forward ssh-agent -v -s A; fenv=; await ag3.err 'INFO  forwarding' 1
  ask; stop ag3
  ambient=; stop_server; serve
}

exercise() {
  start
  server echo 127.0.0.1:0 echo:; ea=$(cat "$D/echo.addr")
  s new Work --shell=none -- /bin/cat
  errors; data; events; api; lists; opens; agent
}
for run in ref stock openrex; do exercise >"$dir/$run.txt" 2>&1; done
status=0
for run in stock openrex; do
  if ! diff -u "$dir/ref.txt" "$dir/$run.txt"; then
    echo "Forwards differ from Rex for $run (diff above: - reference, + $run)." >&2; status=1
  fi
done
[ "$status" = 0 ] && echo "Forwards matched Rex across $(grep -c '^\$ ' "$dir/ref.txt") commands for the stock CLI and openrex: output, exit status, forwarded bytes, events and tunnel info."
exit "$status"
