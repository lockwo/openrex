#!/bin/sh
# Run every read-only, listing and inspect command of the CLI against a
# reference Rex server and an OpenRex server in several states: no sessions,
# one session, several sessions with a split, a zoomed block, a detached
# block and a floating layer, and after the last session is killed. Each
# command runs with stdout as a terminal and without, through rex against
# the reference, openrex against OpenRex and the stock rex against OpenRex.
# Then run the server commands with every kind of -S and REX_SERVER value.
# Compare normalized stdout, stderr and exit status.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-states.XXXXXX)
a= b= m=
cleanup() {
  for pid in "$a" "$b" "$m"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done
  # Servers the server command cases started.
  for f in "$dir"/t-*/run/rex/servers/*/runtime.json; do
    [ -f "$f" ] && kill "$(sed -E 's/.*"pid": ?([0-9]+).*/\1/' "$f")" 2>/dev/null || :
  done
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state" XDG_DATA_HOME="$dir/data" XDG_RUNTIME_DIR="$dir/run" TERM=xterm-256color COLUMNS=120 LINES=40
unset NO_COLOR CLICOLOR CLICOLOR_FORCE
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION REX_CONFIG OPENREX_BLOCK_ID OPENREX_WINDOW_ID OPENREX_SESSION_ID OPENREX_BLOCK OPENREX_WINDOW OPENREX_SESSION OPENREX_TOKEN OPENREX_URL
# The two sockets have names of the same length, so columns line up alike.
"$rex" server run --listen "unix://$dir/reference" --restore=false --state-dir "$dir/ref-state" >"$dir/ref.log" 2>&1 & a=$!
"$openrex" server run --listen "unix://$dir/candidate" --http-listen 127.0.0.1:0 --restore=false --state-dir "$dir/our-state" >"$dir/ours.log" 2>&1 & b=$!
for i in $(seq 1 160); do
  [ -S "$dir/reference" ] && [ -S "$dir/candidate" ] &&
    "$rex" --autostart=false -S "unix://$dir/reference" server status >/dev/null 2>&1 &&
    "$rex" --autostart=false -S "unix://$dir/candidate" server status >/dev/null 2>&1 && break
  kill -0 "$a" && kill -0 "$b" || exit 1; sleep .05
done

# A server that accepts connections and never answers them shows how each
# command applies --timeout.
python3 -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(64); held = []
while True: held.append(s.accept())' "$dir/mute" & m=$!
for i in $(seq 1 100); do [ -S "$dir/mute" ] && break; kill -0 "$m" || exit 1; sleep .05; done

# Setup always uses the stock CLI against both servers, so they hold the
# same state.
s() { for socket in reference candidate; do "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@" </dev/null >/dev/null; done; }
sq() { _s=$1; shift; "$rex" --autostart=false --timeout 5s -S "unix://$dir/$_s" "$@"; }
# ontty runs a command with a terminal on its standard streams. BSD script
# takes the command as arguments, util-linux script as one shell string.
if script -q /dev/null true >/dev/null 2>&1; then
  ontty() { script -q /dev/null "$@"; }
else
  ontty() {
    _c=; for _a; do _c="$_c '$(printf %s "$_a" | sed "s/'/'\\\\''/g")'"; done
    script -qec "$_c" /dev/null
  }
fi
# c runs one command through the client under test.
c() {
  case $client in
    reference) set -- "$rex" --autostart=false --timeout 5s -S "unix://$dir/${mute:-reference}" "$@" ;;
    openrex) set -- "$openrex" --autostart=false --timeout 5s -S "unix://$dir/${mute:-candidate}" "$@" ;;
    interop) set -- "$rex" --autostart=false --timeout 5s -S "unix://$dir/${mute:-candidate}" "$@" ;;
  esac
  # A stream runs until interrupted: stop it after a moment, as a person
  # would with ^C.
  [ "$stream" = no ] || set -- sh -c '"$@" & p=$!; sleep .3; kill -INT $p 2>/dev/null; wait $p' sh "$@"
  # shellcheck disable=SC2086
  set -- env $cenv "$@"
  if [ "$tty" = yes ]; then ontty "$@"; else "$@"; fi
}
# IDs, ID suffixes, times, process details and the program name differ
# between the runs by construction.
norm() {
  sed -E -e 's/^\^D\x08\x08//; s/\r*$//' -e '/\(OpenRex only\)/d' \
    -e "s#$dir/(reference|candidate)#SOCK#g; s#$dir#DIR#g" \
    -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+(Z|[+-][0-9]{2}:[0-9]{2})/TIME/g; s/^[0-9]{2}:[0-9]{2}:[0-9]{2}  /CLOCK  /' \
    -e 's/(session|window|block|client|layer|split):[0-9a-f-]{36}/\1:ID/g' \
    -e 's/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/UUID/g' \
    -e 's/(^|[^0-9A-Za-z])[0-9a-f]{8}([^0-9A-Za-z]|$)/\1HEX8\2/g' \
    -e 's/(^|[^0-9A-Za-z])[0-9a-f]{6}([^0-9A-Za-z]|$)/\1SHORT\2/g' \
    -e 's/[0-9]+(ms|s|m|h) ago/AGO/g; s/"(pid|revision)": ?[0-9]+/"\1":N/g; s/^(pid|revision): [0-9]+$/\1: N/' \
    -e 's/"(rex_version|version)": ?"[^"]*"/"\1":"V"/g; s/^version: .*/version: V/; s/(rex|openrex) (1\.0\.1|development)/rex V/g' \
    -e 's/OpenRex/Rex/g; s/openrex/rex/g'
}
# t records one command, with stdout as a terminal and without.
ttys='no yes' mute= cenv=
t() {
  for tty in $ttys; do
    status=0
    c "$@" </dev/null >"$dir/out" 2>"$dir/err" || status=$?
    printf '$ %s (tty: %s)\n' "$*" "$tty"
    for f in out err; do printf -- '-- %s\n' "$f"; norm <"$dir/$f"; done
    printf -- '-- exit %s\n' "$status"
  done
}
ev() { stream=yes; t "$@"; stream=no; }
stream=no
reads() {
  t ls; t ls -q; t ls --json; t ls --short=false; t list; t session ls; t session ls -q; t session ls --json
  t session inspect; t session inspect --json; t session inspect Work; t session inspect Work --json; t session inspect Nope
  t window ls; t window ls -q; t window ls --json; t window ls -A; t window ls -A --json; t window ls -A -q
  t window ls -s Work; t window ls -s Work --short=false; t window ls -s Nope
  t window inspect; t window inspect --json; t window inspect -s Work 1; t window inspect -s Work Two --json; t window inspect -s Work 9
  t block ls; t block ls -q; t block ls --json; t block ls -A; t block ls -A --json; t block ls -A -q
  t block ls -s Work; t block ls -s Work -w 1; t block ls -s Work -w Two --short=false; t block ls -s Other; t block ls -s Nope
  t block inspect; t block inspect --json; t block inspect -s Work Right; t block inspect -s Work Right --json; t block inspect -s Work Nope
  t block inspect -s Other Loose --json
  t block types; t block types --json
  t client ls; t client ls -q; t client ls --json; t client ls -s Work; t client inspect; t client inspect Nope
  t fwd ls; t fwd ls -A; t fwd ls -A -q; t fwd ls --json; t fwd ls -s Work --json; t fwd ls -s Nope
  t keymap; t keymap --json; t actions; t actions --json
  t whoami; t whoami --json; t server status; t server status --json
  t hosts; t hosts --json; t hosts list
  # Method descriptions are OpenRex's own words: compare the methods, how
  # results print, and errors.
  t api ls -q; t api describe nope.method; t api call session.list; t api call -s Work session.list_blocks
  t api call target.resolve '{"kinds":["block"],"queries":[""]}'; t api call nope.method
  t config check; t config check --json
  t capture; t capture --trim; t capture -s Work; t capture -s Work -b Right --trim; t capture -s Nope; t capture -s Other
  t wait --for 50ms -s Work 1; t wait --for 50ms Nope; t wait --for 50ms --json -s Work Right
  ev events; ev events --json; ev events -s Work; ev events -s Nope; ev events --all --json
}
# Errors and help pages are styled on a terminal, as --color and NO_COLOR
# allow.
styles() {
  t ls --bogus; t --color=always ls --bogus; t ls --color=always --bogus; t ls --bogus --color=always
  t --color=never ls --bogus; t --color=bogus ls; t nope --color=always; t ls --color=always x
  t --help; t ls --help; t api --help; t window --help; t session; t --color=always help; t help ls --color=always
  t kill Nope; t api call nope.method; t events -s Nope; t do -s Nope -e return
  # Global flags after an external command's name.
  t api call nope.method --color=always; t api describe nope --color=always; t events -s Nope --color=always
  t do -s Nope -e return --color=always; t api ls -q --timeout=2s --color=never
  # do resolves what the kind of action needs: a block action its block
  # within -s, a client action its client, an init.lua action nothing.
  t do com.superlogical.terminal.reset; t do -s Nope com.superlogical.terminal.reset
  t do -s Nope -b Nope com.superlogical.terminal.reset; t do -b Nope com.superlogical.terminal.reset
  t do -s Nope dev_layout; t do dev_layout; t do -s Nope foo.bar; t do com.superlogical.nope.x; t do -b Nope -e return
  # The API catalog, every method's description and schemas.
  t api ls; t api ls --json; t api describe session.view; t api describe client.list --json
  ttys=no
  for method in $("$rex" --autostart=false -S "unix://$dir/reference" api ls -q); do t api describe "$method"; t api describe "$method" --json; done
  ttys='no yes'
  cenv=NO_COLOR=1; t ls --bogus; t --color=always ls --bogus; cenv=NO_COLOR=; t ls --bogus; cenv=
}
exercise() {
  printf '# state: styles\n'; styles
  printf '# state: no sessions\n'; reads
  s new Work --shell=none -- /bin/cat; s window rename -s Work Main; s block rename -s Work Base
  printf '# state: one session\n'; reads
  s new Other --shell=none -- /bin/cat; s window rename -s Other OtherTab
  s run -s Work --split=right --label Right --shell=none -- /bin/cat
  s window new -s Work Two --shell=none -- /bin/cat; s block rename -s Work -w Two TwoBlock
  s window focus -s Work Main; s zoom -s Work Right --on
  for socket in reference candidate; do
    sid=$(sq "$socket" ls --json | jq -er '.sessions[]|select(.label=="Other").session_id')
    sq "$socket" api call session.new_block "{\"session_id\":\"$sid\",\"flavor\":\"com.superlogical.terminal.shell\",\"label\":\"Loose\",\"options\":{\"shell\":\"none\",\"command\":[\"/bin/cat\"]}}" >/dev/null
    sq "$socket" api call session.new_layer "{\"session_id\":\"$sid\",\"bounds\":[0.1,0.1,0.5,0.5],\"layout\":{\"block\":{\"flavor\":\"com.superlogical.terminal.shell\",\"label\":\"Float\",\"options\":{\"shell\":\"none\",\"command\":[\"/bin/cat\"]}}}}" >/dev/null
  done
  printf '# state: several sessions\n'; reads
  s kill Work Other
  printf '# state: last session killed\n'; reads
  # The later --timeout wins over the one c gives.
  printf '# state: server never answers\n'; ttys=no mute=mute
  for cmd in ls 'api call server.status' 'api ls -q' 'api describe x' events 'do -e return' 'server status' whoami capture 'wait x'; do
    # shellcheck disable=SC2086
    t --timeout 200ms $cmd
  done
  ttys='no yes' mute=
}

# Server commands take -S and REX_SERVER as Rex's do: run and install ignore
# them; stop, start, logs and the tailscale commands act on the server they
# name, which must be a socket of this machine; and an error about the
# server REX_SERVER names says so. Each program runs in directories of its
# own, beside a server of its own on live.sock. Where each keeps its state
# directory differs by design.
tenv() { HOME="$T/home" XDG_CONFIG_HOME="$T/config" XDG_STATE_HOME="$T/state" XDG_RUNTIME_DIR="$T/run" "$@"; }
tup() { [ -S "$1" ] && tenv "$tprog" --autostart=false --timeout 2s -S "unix://$1" server status >/dev/null 2>&1; }
tlive() {
  if tup "$T/live.sock"; then return 0; fi
  rm -f "$T/live.sock"
  # shellcheck disable=SC2086
  tenv "$tprog" server run --listen "unix://$T/live.sock" --restore=false --state-dir "$T/live-state" $thttp >>"$T/live.log" 2>&1 &
  tlivepid=$!
  for _ in $(seq 1 100); do if tup "$T/live.sock"; then return 0; fi; sleep .05; done
}
# tdown stops every server of the program but the one on live.sock.
tdown() {
  if tup "$T/run/rex/server.sock"; then tenv "$tprog" --autostart=false server stop >/dev/null 2>&1 || :; fi
  for f in "$T"/run/rex/servers/*/runtime.json; do
    if [ -f "$f" ] && ! grep -q live.sock "$f"; then kill "$(sed -E 's/.*"pid": ?([0-9]+).*/\1/' "$f")" 2>/dev/null || :; fi
  done
}
thash() { printf %s "$1" | { sha256sum 2>/dev/null || shasum -a 256; } | cut -d' ' -f1; }
tnorm() {
  sed -E -e "s#$(thash "unix://$T/run/rex/server.sock")#H_OWN#g; s#$(thash "unix://$T/live.sock")#H_LIVE#g; s#$(thash "unix://$T/none.sock")#H_NONE#g" \
    -e "s#$T/(home/Library/Application Support/rex|state/rex|config/(open)?rex/state)#STATE#g; s#$T#T#g" \
    -e 's/^(pid|started|version): .*/\1: X/; s/\(pid [0-9]+\)/(pid N)/' \
    -e 's/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/UUID/g; s/OpenRex/Rex/g; s/openrex/rex/g'
}
# tp FORM VALUE ARGS... runs one command with no -S, with -S VALUE, with
# --server VALUE after it or with REX_SERVER=VALUE, and shows which servers
# run afterwards. A server run is stopped once it listens.
tp() {
  _form=$1 _v=$2; shift 2
  _shown="[$_form $_v] $*"
  tlive; tdown
  # shellcheck disable=SC2086
  case "$*" in *"server run"*|*"server start"*) set -- "$@" $thttp ;; esac
  case $_form in
    none) set -- "$tprog" --autostart=false --timeout 5s "$@" ;;
    S) set -- "$tprog" --autostart=false --timeout 5s -S "$_v" "$@" ;;
    after) set -- "$tprog" --autostart=false --timeout 5s "$@" --server "$_v" ;;
    env) set -- env REX_SERVER="$_v" "$tprog" --autostart=false --timeout 5s "$@" ;;
  esac
  _st=0
  case "$_shown" in
    *"server run"*)
      tenv "$@" </dev/null >"$T/out" 2>&1 & _p=$!
      for _ in $(seq 1 60); do
        if ! kill -0 "$_p" 2>/dev/null || tup "$T/run/rex/server.sock"; then break; fi
        sleep .05
      done
      if kill -0 "$_p" 2>/dev/null; then kill "$_p"; wait "$_p" 2>/dev/null || :; _st=listening; else wait "$_p" || _st=$?; fi
      grep -E 'rror|ready' "$T/out" | sed -E 's/.*(Error|ERROR|error)/\1/; s/.*ready.* (endpoint=[^ ]+).*/ready \1/' >"$T/out2" || :
      mv "$T/out2" "$T/out" ;;
    *) tenv "$@" </dev/null >"$T/out" 2>&1 || _st=$? ;;
  esac
  printf '$ %s -> %s\n' "$_shown" "$_st" | tnorm
  tnorm <"$T/out" | sed 's/^/    /'
  _l=down _o=down
  if tup "$T/live.sock"; then _l=up; fi
  if tup "$T/run/rex/server.sock"; then _o=up; fi
  echo "    live: $_l own: $_o"
  tdown
}
targets() {
  tprog=$1 thttp= tlivepid=
  [ "$1" = "$rex" ] || thttp='--http-listen 127.0.0.1:0'
  T=$dir/t-$2; mkdir -p "$T/home"; mkdir -m 700 "$T/run"; T=$(cd "$T" && pwd -P)
  for cmd in stop 'stop --discard' status logs "start --state-dir $T/s" "run --state-dir $T/s" 'tailscale off'; do
    # shellcheck disable=SC2086
    tp none '' server $cmd
    for v in "unix://$T/none.sock" "unix://$T/live.sock" "$T/live.sock" foo ssh://nobody@127.0.0.1:1 127.0.0.1:1 http://127.0.0.1:1; do
      # shellcheck disable=SC2086
      tp S "$v" server $cmd
      # shellcheck disable=SC2086
      tp env "$v" server $cmd
    done
    # shellcheck disable=SC2086
    tp after "unix://$T/live.sock" server $cmd
  done
  tdown
  if [ -n "$tlivepid" ]; then kill "$tlivepid" 2>/dev/null || :; wait "$tlivepid" 2>/dev/null || :; fi
}
# Each exercise ends with no sessions, so every client sees the same states.
for client in reference openrex interop; do exercise >"$dir/$client.txt"; done
targets "$rex" reference >"$dir/targets-reference.txt"; targets "$openrex" openrex >"$dir/targets-openrex.txt"
[ -z "${KEEP:-}" ] || cp "$dir"/*.txt "$KEEP"
fail=0
for client in openrex interop; do
  if ! diff -u "$dir/reference.txt" "$dir/$client.txt"; then
    echo "CLI output in server states differs from Rex (diff above: - reference, + $client)." >&2
    fail=1
  fi
done
if ! diff -u "$dir/targets-reference.txt" "$dir/targets-openrex.txt"; then
  echo "Server commands take -S and REX_SERVER differently from Rex (diff above: - reference, + openrex)." >&2
  fail=1
fi
[ "$fail" = 0 ] || exit 1
# The API pages, byte for byte.
for page in llms.txt llms.html; do
  curl -fsS --unix-socket "$dir/reference" "http://rex/$page" >"$dir/ref-$page"
  curl -fsS --unix-socket "$dir/candidate" "http://rex/$page" >"$dir/our-$page"
  cmp "$dir/ref-$page" "$dir/our-$page" || { echo "/$page differs from Rex's" >&2; exit 1; }
done
echo "CLI output matched Rex in four server states across $(grep -c '^\$ ' "$dir/reference.txt") commands, with and without a terminal, through openrex and the stock rex, and in $(grep -c '^\$ ' "$dir/targets-reference.txt") server commands with -S and REX_SERVER: stdout, stderr and exit status."
