#!/bin/sh
# Compare device pairing and the macOS privacy methods of the reference Rex
# server and OpenRex over their local sockets, with the stock rex CLI:
# server.status's pairing member, server.pairing.close/confirm/reject/remove
# without a device, their validation errors and exit statuses, the method
# list, server.apple.privacy_status and server.apple.grant_file_access.
# For these the reference runs under sandbox-exec with the network denied,
# so that its pairing stays offline.
#
# The second half pairs devices for real on both servers, online: each
# server's pairing tunnel waits on Superlogical's relays, and
# tests/pairdevice dials it from the link as the stock Rex app does. It
# compares the links' parts, what a device is told at each step of asking to
# pair, being confirmed, turned away and forgotten, the owner's view of it,
# the stock CLI reaching the server through the tunnel as a paired device
# (ls, whoami, a refused local-only method), the device after a restart and
# after it is removed. Last, an HTTP caller holding OpenRex's bearer token is
# listed the way Rex lists a caller on a TCP listener started with
# --allow-anonymous.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-pairing.XXXXXX)
a= b= dev= anon= refon= fwd=
cleanup() { for pid in "$dev" "$fwd" "$anon" "$refon" "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
# Build the scripted device with the caller's Go caches, before HOME moves
# into the test.
(cd "$(dirname "$0")/.." && go build -p 2 -o "$dir/pairdevice" ./tests/pairdevice)
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state" XDG_RUNTIME_DIR="$dir/run"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION REX_HOME OPENREX_TOKEN OPENREX_URL
mkdir -p "$dir/run"; chmod 700 "$dir/run"
offline=
if command -v sandbox-exec >/dev/null 2>&1; then
  cat >"$dir/offline.sb" <<'EOF'
(version 1)
(allow default)
(deny network-outbound (remote ip))
(deny network-inbound (local ip))
(deny network-bind (local ip))
(deny network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))
EOF
  offline="sandbox-exec -f $dir/offline.sb"
fi
$offline "$rex" server run --listen "unix://$dir/ref.sock" --restore=false --state-dir "$dir/ref-state" >"$dir/ref.log" 2>&1 & a=$!
start_ours() {
  "$openrex" server run --listen "unix://$dir/ours.sock" --http-listen 127.0.0.1:0 --restore=false --state-dir "$dir/ours-state" >"$dir/ours.log" 2>&1 & b=$!
  for i in $(seq 1 160); do
    url=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$dir/ours.log")
    [ -n "$url" ] && [ -S "$dir/ours.sock" ] && return 0
    kill -0 "$b" || exit 1; sleep .05
  done
  echo "OpenRex did not start" >&2; exit 1
}
start_ours
for i in $(seq 1 160); do [ -S "$dir/ref.sock" ] && break; kill -0 "$a" || exit 1; sleep .05; done
r() { $offline "$rex" --autostart=false --timeout 5s -S "unix://$dir/$side.sock" "$@"; }
norm() { sed -E "s#$dir#DIR#g; s/control-[0-9]+/control-N/g; s/json: unable to /json: cannot /g"; }
run() { set +e; "$@" >"$dir/out" 2>"$dir/err"; s=$?; set -e; printf '[%s] %s\n' "$s" "$(cat "$dir/out" "$dir/err" | norm)"; }
c() { run r api call "$@"; }
status_pairing() { r api call server.status | jq -c .pairing; }
status_lines() { r server status | grep -ci pair || :; }
listed() { r api list | grep -E '^server\.(pairing|apple)\.'; }

compared() {
  echo "# status"
  run status_pairing
  run status_lines
  echo "# close without a window"
  c server.pairing.close
  c server.pairing.close '{"x":1}'
  echo "# confirm, reject and remove without a device"
  k=7a109845690c9307f1bd670b7e174241b8d395740237fe34abd5d20f010b9d26
  for m in confirm reject remove; do
    for p in '' '{}' '{"device_id":""}' '{"device_id":"nodekey:abc"}' "{\"device_id\":\"nodekey:$(echo $k | tr a-f A-F)\"}" \
      "{\"device_id\":\"nodekey:$k\"}" "{\"device_id\":\" nodekey:$k\"}" "{\"device_id\":\"NODEKEY:$k\"}" "{\"device_id\":\"$k\"}" \
      "{\"device_id\":\"nodekey:${k}00\"}" '{"device_id":5}' "{\"device_id\":\"nodekey:$k\",\"extra\":true}"; do
      if [ -z "$p" ]; then c server.pairing.$m; else c server.pairing.$m "$p"; fi
    done
  done
  echo "# method list"
  run listed
  echo "# file access"
  mkdir -p "$dir/files"; : >"$dir/files/dropped.txt"
  c server.apple.grant_file_access "{\"files\":[{\"path\":\"$dir/files/dropped.txt\"},{\"path\":\"$dir/files\"},{\"path\":\"relative.txt\"},{\"path\":\"$dir/files/gone\"},{\"token\":\"x\"},{\"path\":\"$dir/files/dropped.txt\",\"extra\":1}]}"
  c server.apple.grant_file_access "{\"files\":[{\"path\":\"$dir/files/gone\",\"token\":\"not-a-token\"}]}"
  c server.apple.grant_file_access '{"files":[]}'
  c server.apple.grant_file_access '{"files":null}'
  c server.apple.grant_file_access '{}'
  c server.apple.grant_file_access '{"files":"x"}'
  c server.apple.grant_file_access "$(jq -cn '{files:[range(257)|{path:"/"}]}')"
  echo "# privacy"
  c server.apple.privacy_status
  c server.apple.privacy_status '{"x":1}'
}
side=ref; compared >"$dir/ref.txt"
side=ours; compared >"$dir/ours.txt"
if ! diff -u "$dir/ref.txt" "$dir/ours.txt"; then echo "pairing and privacy differ from the reference" >&2; exit 1; fi
echo "pairing and privacy without a device match the reference ($(grep -c '^\[' "$dir/ref.txt") calls)"

fail() { echo "pairing: $*" >&2; exit 1; }

# Devices pair with both servers for real, online. The reference above
# stays offline; a second one runs online.
start_refon() {
  "$rex" server run --listen "unix://$dir/refon.sock" --restore=false --state-dir "$dir/refon-state" >>"$dir/refon.log" 2>&1 & refon=$!
  for i in $(seq 1 160); do [ -S "$dir/refon.sock" ] && return 0; kill -0 "$refon" || exit 1; sleep .05; done
  fail "the reference did not start"
}
restart() {
  if [ "$side" = refon ]; then kill "$refon"; wait "$refon" 2>/dev/null || :; refon=; rm -f "$dir/refon.sock"; start_refon
  else kill "$b"; wait "$b" 2>/dev/null || :; b=; start_ours; fi
}
start_refon
o() { "$rex" --autostart=false --timeout 60s -S "unix://$dir/$side.sock" "$@"; }
# dev NAME COMMAND...: the device NAME, the same device on both servers.
dev() { n=$1; shift; "$dir/pairdevice" -timeout 90s -key "$dir/dev-$n.key" "$link" "$@"; }
# x: the stock CLI, reaching the server through the device's forwarder.
x() { "$rex" --autostart=false --timeout 20s -S "http://$fwdaddr" "$@"; }
forward() {
  "$dir/pairdevice" -timeout 10m -key "$dir/dev-$1.key" "$link" forward 127.0.0.1:0 >"$dir/fwd" 2>&1 & fwd=$!
  for i in $(seq 1 600); do fwdaddr=$(head -n1 "$dir/fwd"); case $fwdaddr in 127.*) return 0 ;; esac; kill -0 "$fwd" 2>/dev/null || break; sleep .05; done
  fail "the device could not reach the tunnel: $(cat "$dir/fwd")"
}
unforward() { kill "$fwd"; wait "$fwd" 2>/dev/null || :; fwd=; }
pnorm() { sed -E "s#$dir#DIR#g; s/\"code\":\"[0-9]{6}\"/\"code\":\"CODE\"/g; s/^code [0-9]{6}$/code CODE/; s/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z/TIME/g; s/127\.0\.0\.1:[0-9]+/ADDR/g; s/$(id -un)/USER/g"; }
prun() { set +e; "$@" >"$dir/out" 2>"$dir/err"; s=$?; set -e; printf '[%s] %s\n' "$s" "$(cat "$dir/out" "$dir/err" | pnorm)"; }
status() { o api call server.status | jq -c '.pairing|del(.devices[]?.connected)'; }
ask() { printf '{"token":"%s","name":"%s"}' "$token" "$1"; }
code_of() { sed -n 's/^code //p' "$1" | head -n1; }

flow() {
  link=$(o api call server.pairing.open '{"name":"Studio\u0007 Mac"}' | jq -r .link); token=${link##*&t=}
  echo "# the link"
  prun dev a address
  prun sh -c "\"$dir/pairdevice\" -key \"$dir/dev-a.key\" '$link' relays | jq -c '.relays|sort'"
  prun status
  echo "# a device that hasn't asked"
  for m in GET HEAD DELETE PUT; do prun dev a request $m; done
  echo "# requests that aren't valid"
  for body in '' x '[]' 'null' '{"token":5}' '{"name":5}' '{"token":"wrong"}' "$(ask x) x" \
    "{\"token\":\"$token\",\"pad\":\"$(head -c 4060 /dev/zero | tr '\0' a)\"}"; do
    prun dev a request POST "$body"
  done
  echo "# asking"
  dev a -name "$(printf 'Phone\tA')" pair >"$dir/pair-a" 2>&1 & dev=$!
  for i in $(seq 1 600); do [ -n "$(code_of "$dir/pair-a")" ] && break; kill -0 "$dev" 2>/dev/null || break; sleep .05; done
  code=$(code_of "$dir/pair-a")
  prun status
  [ "$(status | jq -r .request.code)" = "$code" ] && echo "the device and the owner see the same code"
  id=$(status | jq -r .request.device_id)
  echo "# another device while the first waits"
  prun dev b request POST "$(ask b)"
  prun dev b request GET
  echo "# the waiting device asks again"
  [ "$(dev a request POST "$(ask again)" | sed -n 's/.*"code":"\([0-9]*\)".*/\1/p')" = "$code" ] && echo "it keeps its code"
  echo "# confirmed"
  prun sh -c "\"$rex\" --autostart=false --timeout 60s -S unix://$dir/$side.sock api call server.pairing.confirm '{\"device_id\":\"$id\"}' | jq -c '.pairing|del(.devices[]?.connected)'"
  wait "$dev" || :; dev=
  pnorm <"$dir/pair-a"
  prun dev a request GET
  prun dev a request DELETE
  echo "# the paired device uses the API"
  forward a
  prun x ls
  prun x api call server.whoami
  prun sh -c "\"$rex\" --autostart=false --timeout 20s -S http://$fwdaddr api call client.list | jq -c '[.clients[].principal]'"
  prun sh -c "\"$rex\" --autostart=false --timeout 20s -S http://$fwdaddr api call server.status | jq -c .pairing"
  prun x api call server.pairing.close
  unforward
  echo "# the link stopped working"
  prun dev b request POST "$(ask b)"
  prun status
  echo "# turned away"
  link=$(o api call server.pairing.open '{"name":"Studio"}' | jq -r .link); token=${link##*&t=}
  prun dev c request POST "$(ask c)"
  cid=$(status | jq -r .request.device_id)
  prun sh -c "\"$rex\" --autostart=false --timeout 60s -S unix://$dir/$side.sock api call server.pairing.reject '{\"device_id\":\"$cid\"}' | jq -c '.pairing|del(.devices[]?.connected)'"
  prun dev c request GET
  prun dev c request POST "$(ask c)"
  echo "# withdrawn and abandoned"
  prun dev b request POST "$(ask b)"
  prun dev b request DELETE
  prun status
  prun dev b request POST "$(ask b)"
  sleep 17
  prun status
  o api call server.pairing.close >/dev/null
  echo "# after a restart"
  restart
  for i in $(seq 1 600); do [ "$(status | jq -r .state)" = on ] && break; sleep .05; done
  prun status
  forward a
  prun x ls
  unforward
  echo "# removed"
  prun sh -c "\"$rex\" --autostart=false --timeout 60s -S unix://$dir/$side.sock api call server.pairing.remove '{\"device_id\":\"$id\"}' | jq -c .pairing"
  set +e; dev a -timeout 20s request GET >/dev/null 2>&1; s=$?; set -e
  echo "the removed device reaching the tunnel: exit $s"
}
side=refon; flow >"$dir/refon.txt"
side=ours; flow >"$dir/ours-flow.txt"
if ! diff -u "$dir/refon.txt" "$dir/ours-flow.txt"; then echo "pairing a device differs from the reference" >&2; exit 1; fi
echo "pairing a device through the tunnel matches the reference ($(grep -c '^\[' "$dir/refon.txt") steps)"
kill "$refon"; wait "$refon" 2>/dev/null || :; refon=
side=ours

# A caller Rex cannot identify, over loopback HTTP: the reference with
# --allow-anonymous and OpenRex with its bearer token list it alike.
principal() { jq -c --arg id "$1" '.clients[]|select(.client_id==$id)|.principal' | sed -E 's/:[0-9]+"/:PORT"/'; }
"$rex" server run --listen "unix://$dir/anon.sock" --extra-listen http://127.0.0.1:0 --allow-anonymous --restore=false --state-dir "$dir/anon-state" >"$dir/anon.log" 2>&1 & anon=$!
for i in $(seq 1 160); do [ -S "$dir/anon.sock" ] && break; kill -0 "$anon" || exit 1; sleep .05; done
side=anon
addr=$(r server status --json | jq -r '.listeners[]|select(.transport=="tcp")|.addresses[0]')
ref=$("$rex" --autostart=false --timeout 5s -S "http://$addr" do -e 'print(rex.json.encode(rex.call("client.list", {})))' | jq -c '.clients[]|select(.principal.transport=="tcp")|.principal' | sed -E 's/:[0-9]+"/:PORT"/')
kill "$anon"; wait "$anon" 2>/dev/null || :; anon=
side=ours
owner=$(cat "$dir/config/openrex/token")
id=client:0123456789abcdef0123456789abcdef
curl -s -o /dev/null -H "Authorization: Bearer $owner" -H "OpenRex-Client: $id" -H 'OpenRex-Client-Info: {"kind":"app","name":"web"}' "$url/api/sessions"
ours=$(r api call client.list | principal "$id")
[ -n "$ref" ] && [ "$ref" = "$ours" ] || fail "an HTTP caller with the token is $ours, Rex lists an anonymous TCP caller as $ref"
echo "an HTTP caller with the bearer token is listed as Rex lists an anonymous TCP caller: $ours"
