#!/bin/sh
# Compare the stock CLI against both servers, then exercise OpenRex's own CLI.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-navigation.XXXXXX)
a= b=
cleanup() { for pid in "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_BLOCK_ID OPENREX_WINDOW_ID OPENREX_SESSION_ID OPENREX_BLOCK OPENREX_WINDOW OPENREX_SESSION OPENREX_TOKEN OPENREX_URL
"$rex" server run --listen "unix://$dir/reference" --restore=false --state-dir "$dir/ref-state" >"$dir/ref.log" 2>&1 & a=$!
"$openrex" server run --listen "unix://$dir/candidate" --http-listen 127.0.0.1:0 --restore=false >"$dir/ours.log" 2>&1 & b=$!
for i in $(seq 1 160); do
  OPENREX_URL=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$dir/ours.log")
  [ -n "$OPENREX_URL" ] && [ -S "$dir/reference" ] && [ -S "$dir/candidate" ] && break
  kill -0 "$a" && kill -0 "$b" || exit 1; sleep .05
done
: "${OPENREX_URL:?OpenRex did not start}"; export OPENREX_URL
r() { "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@"; }
nav() { if [ "$client" = stock ]; then r "$@"; else "$openrex" "$@"; fi; }
# Compare observable topology, not generated IDs, default labels or absolute revisions.
state() {
  r window ls -s "$1" --json | jq -ce '(.active_window_id // "") as $active | [.windows[] | .focused_block_id as $focus | {window:.label, active:(.window_id==$active), panes:[.layers[].blocks[] | {label,focus:(.block_id==$focus)}]}]'
}
expect_code() { expected=$1; shift; status=0; "$@" >"$dir/out" 2>"$dir/err" || status=$?; [ "$status" = "$expected" ] || { echo "Unexpected exit for $1 $2: $status, expected $expected" >&2; return 1; }; }
exercise() {
  r new Work --shell=none -- /bin/cat >/dev/null
  r new Other --shell=none -- /bin/cat >/dev/null
  first=$(r window ls -q -s Work); otherfirst=$(r window ls -q -s Other)
  r window rename "$first" One >/dev/null; r window rename "$otherfirst" OtherTab >/dev/null
  base=$(r window ls --json -s Work | jq -er '.windows[0].focused_block_id')
  r api call -s Work session.set_block_label "{\"block_id\":\"$base\",\"label\":\"Base\"}" >/dev/null
  next=$(r run -s Work --split=right --label Right --shell=none -- /bin/cat)
  last=$(r run -s Work -b "$next" --split=below --label Bottom --keep-open --shell=none -- /bin/sh -c 'read -r line; printf "transfer:%s\n" "$line"; exit 7')
  r window new Two -s Work --shell=none -- /bin/cat >/dev/null; r window new Three -s Work --shell=none -- /bin/cat >/dev/null
  for pair in Work:Two Work:Three Other:OtherTab; do
    label=${pair#*:}; sess=${pair%:*}
    pane=$(r window ls --json -s "$sess" | jq -er --arg label "$label" '.windows[]|select(.label==$label).focused_block_id')
    r api call -s "$sess" session.set_block_label "{\"block_id\":\"$pane\",\"label\":\"$label\"}" >/dev/null
  done
  nav block focus "$base"; state Work
  nav focus right -s Work; state Work
  nav focus down -s Work; state Work
  nav focus next -s Work; state Work
  nav focus next -s Work --wrap; state Work
  nav focus left -s Work --wrap; state Work
  nav focus prev -s Work --wrap; state Work
  nav window focus prev -s Work --wrap; state Work
  nav focus 2 -s Work; state Work
  nav window focus next -s Work; state Work
  nav window move Three -s Work --before One; state Work
  nav window move Three -s Work --after Two; state Work
  nav window move Three -s Work --index 1; state Work
  nav window move Three -s Work --index 99; state Work
  nav window move One -s Work --to Other --before OtherTab --focus; state Work; state Other
  nav window ls -s Other -q | head -1 | grep -Fx "$first" >/dev/null
  nav block focus "$last"; nav send -s Other 'still alive'; nav send-key -s Other enter; expect_code 7 nav wait "$last"
  r capture -b "$last" --trim | grep -Fx 'transfer:still alive' >/dev/null
  expect_code 2 nav focus right --window One -s Other
  expect_code 2 nav focus One --wrap -s Other
  expect_code 2 nav window move One --index 0 -s Other
  expect_code 3 nav window close Two Missing -s Work; state Work
  nav window close Two Three -s Work; state Work
  expect_code 1 nav focus right -s Work
  expect_code 1 nav window focus next -s Work
  nav window close One -s Other; state Other
  r api call -s Work session.destroy >/dev/null; r api call -s Other session.destroy >/dev/null
}
socket=reference; client=stock; exercise >"$dir/baseline"
socket=candidate; exercise >"$dir/interop"; cmp "$dir/baseline" "$dir/interop"
client=openrex; exercise >"$dir/native"; cmp "$dir/baseline" "$dir/native"
echo 'Navigation matched Rex across three client/server configurations, including pane geometry, wrap, window ordering, transfer with live input, and bulk close.'
