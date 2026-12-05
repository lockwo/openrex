#!/bin/sh
# Compare the administrative commands of the stock CLI against the reference
# server with openrex against OpenRex: whoami, client ls/inspect, block types,
# and the server lifecycle (server start, status, logs, stop, autostart).
# Fields that name the server's transport, process or version differ by
# construction and are normalized away; their presence is still compared.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-admin.XXXXXX)
a= b=
cleanup() {
  for pid in "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done
  # Servers that server start launched in the lifecycle HOMEs.
  for h in "$dir/ref-home" "$dir/ours-home"; do
    [ -d "$h" ] || continue
    HOME="$h" XDG_CONFIG_HOME="$h/config" XDG_STATE_HOME="$h/state" XDG_RUNTIME_DIR="$h/run" "$rex" --autostart=false server stop >/dev/null 2>&1 || :
    HOME="$h" XDG_CONFIG_HOME="$h/config" OPENREX_URL= "$openrex" server stop >/dev/null 2>&1 || :
  done
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state" XDG_DATA_HOME="$dir/data" XDG_RUNTIME_DIR="$dir/run"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_BLOCK_ID OPENREX_WINDOW_ID OPENREX_SESSION_ID OPENREX_TOKEN OPENREX_URL
"$rex" server run --listen "unix://$dir/reference" --restore=false --state-dir "$dir/ref-state" >"$dir/ref.log" 2>&1 & a=$!
"$openrex" server run --listen "unix://$dir/candidate" --http-listen 127.0.0.1:0 --restore=false --state-dir "$dir/ours-state" >"$dir/ours.log" 2>&1 & b=$!
for i in $(seq 1 160); do
  url=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$dir/ours.log")
  [ -n "$url" ] && [ -S "$dir/reference" ] && [ -S "$dir/candidate" ] && break
  kill -0 "$a" && kill -0 "$b" || exit 1; sleep .05
done
: "${url:?OpenRex did not start}"

s() { "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@" </dev/null >/dev/null; }
# Both CLIs reach their server over its socket. viaS reaches OpenRex's
# through its HTTP listener instead, with the token.
c() {
  if [ "$side" = reference ]; then REX_SERVER=${inTerm:+unix://$dir/$socket} "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@"
  elif [ -n "${viaS:-}" ]; then "$openrex" -S "$url" "$@"
  else REX_SERVER=${inTerm:+unix://$dir/$socket} "$openrex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@"; fi
}
norm() {
  sed -E -e 's/(session|window|block|client):[0-9a-f-]{36}/\1:ID/g' \
    -e 's/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/UUID/g' \
    -e 's/(^|[^0-9A-Za-z])[0-9a-f]{6}([^0-9A-Za-z]|$)/\1SHORT\2/g' \
    -e 's/OpenRex/Rex/g; s/openrex/rex/g' \
    -e 's#(unix|https?)://[^ ,)"]*#ENDPOINT#g; s#running at /[^ ,]*#running at ENDPOINT#' \
    -e 's/^(you|endpoint|listener|pid|instance|host|started|version|log): .*/\1: X/' \
    -e 's/(pid|PID) [0-9]+/\1 N/g'
}
# Table headers are padded to the widest cell, which normalized columns hide.
squeeze() { sed -E '1s/  +/  /g'; }
# Record one command: normalized stdout, stderr and exit status.
t() {
  status=0
  c "$@" </dev/null >"$dir/out" 2>"$dir/err" || status=$?
  printf '$ %s\n-- out\n' "$*"; norm <"$dir/out"
  printf -- '-- err\n'; norm <"$dir/err"
  printf -- '-- exit %s\n' "$status"
}
# Record only the keys of a JSON object.
k() { status=0; c "$@" </dev/null >"$dir/out" 2>/dev/null || status=$?; printf '$ %s (keys)\n' "$*"; jq -c "${jq_keys:-keys}" <"$dir/out"; printf -- '-- exit %s\n' "$status"; }
# Record a table's header and the given columns of its rows.
cols() { n=$1; shift; status=0; c "$@" </dev/null >"$dir/out" 2>"$dir/err" || status=$?; printf '$ %s (columns %s)\n' "$*" "$n"; awk -v n="$n" 'NR==1{print;next}{split(n,f,",");l="";for(i in f)l=l" "$f[i];print l}' "$dir/out" | squeeze | norm; norm <"$dir/err"; printf -- '-- exit %s\n' "$status"; }

exercise() {
  s new Work --shell=none -- /bin/cat
  t whoami extra; t whoami --bogus
  t whoami
  k whoami --json
  B=$(c block ls -A -q --short=false | head -1)
  # A terminal's variables count only on the server that set them, so -S
  # naming a server leaves them out unless the terminal belongs to it.
  # Each call runs in a subshell: macOS's sh can keep a variable assigned
  # for one function call set for the calls after it.
  export REX_BLOCK="$B"
  (inTerm=1 t whoami)
  (inTerm=1 jq_keys='[.session_id!=null,.window_id!=null,.block_id!=null]' k whoami --json)
  if [ "$side" = reference ]; then t whoami; else (viaS=1 t whoami); fi
  unset REX_BLOCK
  t client ls; t client ls -q; t client ls --json -q; t client ls x
  cols 3,6 client ls --all
  t client ls --all -q --short=false
  cols 3 client ls -s Work --all
  jq_keys='.clients|map(keys)|.[0]' k client ls --json
  t client inspect; t client inspect nope; t client inspect a b
  t block types extra
  # OpenRex has no onboarding block, which Rex.app uses for its first run.
  cols 1 block types | grep -v ' com.superlogical.onboarding.onboarding$'
  jq_keys='[.creators[]|select(.name=="com.superlogical.terminal")|.flavors[].flavor]' k block types --json
  t server status
  jq_keys='keys-["pairing","origin","listeners"]' k server status --json
}
side=reference socket=reference exercise >"$dir/reference.txt"
side=candidate socket=candidate exercise >"$dir/candidate.txt"
if ! diff -u "$dir/reference.txt" "$dir/candidate.txt"; then echo "admin commands differ"; exit 1; fi

# The server lifecycle, each side in a HOME of its own with no server.
life() { # side
  h="$dir/$1-home"; mkdir -p "$h"
  if [ "$1" = ref ]; then
    run() { HOME="$h" XDG_CONFIG_HOME="$h/config" XDG_STATE_HOME="$h/state" XDG_RUNTIME_DIR="$h/run" "$rex" "$@"; }
  else
    run() { HOME="$h" XDG_CONFIG_HOME="$h/config" XDG_STATE_HOME="$h/state" XDG_RUNTIME_DIR="$h/run" "$openrex" "$@"; }
  fi
  # Linux names the runtime directory it fell back to, inside each side's home.
  l() { status=0; run "$@" </dev/null >"$dir/out" 2>"$dir/err" || status=$?; printf '$ %s\n' "$*"; sed "s#$h#HOME#g" "$dir/out" | norm | sed -n "1,${lines:-50}p"; sed "s#$h#HOME#g" "$dir/err" | norm | sed -n "1,${elines:-50}p"; printf -- '-- exit %s\n' "$status"; }
  elines=1 l server status
  elines=1 l --autostart=false ls
  l server logs -n 0; l server logs --all -n 3
  l server start
  l server start --env FOO=1 --env BAR
  l server status
  printf '$ server.status (default listener)\n'
  status_json=$(run api call server.status)
  printf '%s\n' "$status_json" | jq -ce '.listeners | map({transport, admission, primary})'
  if run server logs --all | grep -Fq 'OpenRex web client'; then
    echo "server start opened an HTTP listener without --http-listen" >&2
    return 1
  fi
  # Log lines are each server's own; one line is asked for and one comes.
  printf '$ server logs -n 1 (lines)\n'; run server logs -n 1 | wc -l | tr -d ' '
  l ls
  l server stop
  elines=1 l server status
  l ls
  l server stop
}
if OPENREX_URL= HOME="$dir" "$openrex" --autostart=false server status >/dev/null 2>&1; then
  echo "a server already answers at OpenRex's default address; skipping the lifecycle comparison"; exit 1
fi
life ref >"$dir/ref-life.txt"
life ours >"$dir/ours-life.txt"
if ! diff -u "$dir/ref-life.txt" "$dir/ours-life.txt"; then echo "server lifecycle differs"; exit 1; fi
echo 'Admin commands matched Rex: whoami text and JSON shape, client ls/inspect tables and errors, block types, server status, and server start/status/logs/stop with autostart.'
