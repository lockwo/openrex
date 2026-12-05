#!/bin/sh
# Compare a session made the way Rex.app 1.0.0 makes one, at API revision
# 24, between the reference Rex server and OpenRex: an app client
# bootstraps and creates a session whose terminal has the creator options
# Rex.app sends (cwd, the account's login shell, path_prepend, env, size,
# theme and initial_input), then attaches it and takes the block. The
# typed input runs a probe that prints the terminal's PATH, size and
# variables; then the block's size and the session's view are compared.
# Once the app has left, the server answers color queries from the theme.
# Malformed options of the same shape must fail the same way.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
rex=$(cd "$(dirname "$rex")" && pwd -P)/$(basename "$rex"); openrex=$(cd "$(dirname "$openrex")" && pwd -P)/$(basename "$openrex")
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d /tmp/openrex-rexapp.XXXXXX); chmod 700 "$dir"; dir=$(cd "$dir" && pwd -P)
pids=
cleanup() {
  for pid in $pids; do kill "$pid" 2>/dev/null || :; done
  for pid in $pids; do wait "$pid" 2>/dev/null || :; done
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_TOKEN OPENREX_URL
export SHELL=/bin/sh
. "$here/isolate-shell.sh"; isolate_shell "$dir"
(cd "$here/.." && go build -o "$dir/rexapp" ./tests/rexapp)
app="$dir/rexapp"
mkdir -p "$dir/app/bin" "$dir/app/helpers"
# probe.sh prints the terminal's PATH, size and variables, or with a file
# the answers to color queries, read into it.
cat >"$dir/probe.sh" <<'EOF'
if [ -z "${1:-}" ]; then
  echo "probe: PATH=$PATH"
  echo "probe: size $(stty size)"
  echo "probe: env N=$REXAPP_N S=$REXAPP_S OFF=${REXAPP_OFF-unset}"
else
  stty raw -echo
  printf '\033]10;?\007\033]11;?\007\033]12;?\007\033]4;1;?\007\033]4;2;?\007\033]4;3;?\007\033[?996n'
  dd bs=1 count=400 2>/dev/null >"$1" & q=$!
  sleep 1; kill $q 2>/dev/null; stty sane
  echo "probe: replies $(od -An -c "$1" | tr -s ' \n' '  ')"
fi
echo "probe: end"
EOF

start() {
  D=$dir/$run; mkdir -p "$D/home" "$D/run"; chmod 700 "$D" "$D/run"
  rm -f "$D/sock"
  if [ "$run" = ref ]; then
    (cd "$D/home"; HOME="$D/home" XDG_RUNTIME_DIR="$D/run" exec "$rex" server run --listen "unix://$D/sock" --restore=false --state-dir "$D/state") >"$D/server.log" 2>&1 & server_pid=$!
  else
    (cd "$D/home"; HOME="$D/home" XDG_RUNTIME_DIR="$D/run" exec "$openrex" server run --listen "unix://$D/sock" --http-listen 127.0.0.1:0 --restore=false --state-dir "$D/state") >"$D/server.log" 2>&1 & server_pid=$!
  fi
  pids="$pids $server_pid"
  for i in $(seq 1 200); do [ -S "$D/sock" ] && break; sleep .05; done
  [ -S "$D/sock" ] || { cat "$D/server.log" >&2; exit 1; }
}
s() { HOME="$D/home" "$rex" --autostart=false --timeout 5s -S "unix://$D/sock" "$@" </dev/null; }
# Each server puts the directory of its own binary first on PATH.
norm() {
  sed -E -e "s#$(dirname "$rex")#BIN#g; s#$(dirname "$openrex")#BIN#g" -e "s#$D#D#g; s#$dir#DIR#g" \
    -e 's/(session|window|block|client|layer|host):[0-9a-f-]{36}/\1:ID/g; s/"host_id":"[0-9a-f-]{36}"/"host_id":"ID"/g' \
    -e 's/"updated_at":"[^"]*"/"updated_at":"T"/g; s/control-[0-9]+/control-N/g; s/app-[0-9]+/app-N/g; s/"Window [0-9a-f]{8}"/"Window ID"/g'
}
# rexapp_options are the creator options Rex.app sends for a new terminal.
rexapp_options() {
  printf '{"cwd":"%s","shell":"","command":null,"login":true,"interactive":false,"path_prepend":["%s","%s"],"env":{"REXAPP_N":42,"REXAPP_S":"text","REXAPP_OFF":false},"size":{"columns":120,"rows":36,"cell_width_px":9,"cell_height_px":18},"theme":{"foreground":"#d6deeb","background":"#011627","cursor":"#80a4c2","palette":["1=#ef5350","2=#22da6e"],"scheme":"dark"},"initial_input":"sh %s %s\\n"%s}' \
    "$D/home" "$dir/app/bin" "$dir/app/helpers" "$dir/probe.sh" "" "${1:-}"
}
exercise() {
  "$app" -socket "$D/sock" -revision 24 -label rexapp -create "$(rexapp_options)" >"$D/app.out" 2>&1 & app_pid=$!
  pids="$pids $app_pid"
  for i in $(seq 1 200); do s capture -s rexapp 2>/dev/null | grep -q '^probe: end' && break; sleep .05; done
  grep '^created' "$D/app.out" | norm
  s capture -s rexapp --unwrap | grep '^probe:' | norm
  s block call -s rexapp size | norm
  s api call session.view "{\"session_id\":\"$(s ls --json | jq -r '.sessions[]|select(.label=="rexapp").session_id')\"}" | norm
  kill "$app_pid"; wait "$app_pid" 2>/dev/null || :
  # With the app gone the server answers the color queries itself, from
  # the theme the options set.
  for i in $(seq 1 200); do [ "$(s block call -s rexapp size | jq -r .owner)" = null ] && break; sleep .05; done
  s send -s rexapp "sh $dir/probe.sh $D/replies" >/dev/null; s send-key -s rexapp enter >/dev/null
  for i in $(seq 1 200); do [ "$(s capture -s rexapp 2>/dev/null | grep -c '^probe: end')" -ge 2 ] && break; sleep .05; done
  s capture -s rexapp --unwrap | grep '^probe:' | sed 1,4d | norm
  s block call -s rexapp size | norm
  # Malformed options of the same shape, one at a time.
  for bad in ',"path_prepend":"x"' ',"path_prepend":[1]' ',"size":{"columns":0,"rows":36}' ',"size":{"columns":120,"rows":36,"cell_width_px":9}' \
      ',"theme":{"foreground":"zz"}' ',"theme":"x"' ',"initial_input":5' ',"env":{"REXAPP_N":true}' ',"args":["-l"],"command":["/bin/sh"]'; do
    "$app" -socket "$D/sock" -revision 24 -label rexapp-bad -create "$(rexapp_options "$bad")" 2>&1 | norm
  done
  s ls --json | jq -c '[.sessions[].label]'
}
run=ref; start; exercise >"$dir/ref.out"; kill "$server_pid"
run=openrex; start; exercise >"$dir/openrex.out"; kill "$server_pid"
if diff -u "$dir/ref.out" "$dir/openrex.out"; then
  cat "$dir/ref.out"
  echo "compare-rexapp: match ($(wc -l <"$dir/ref.out" | tr -d ' ') lines)"
else
  echo "compare-rexapp: differences" >&2
  exit 1
fi
