#!/bin/sh
# Usage: sh apps/apple/test-workspace.sh SIMULATOR_UDID [xcodebuild options]
# Build the current embedded client and daemon before running this test.
# West also lets devices pair at its web address (--browser-pairing), and
# opening its pairing window goes online to Superlogical's relays.
set -eu
sim=${1:?supply an iOS simulator UDID}; shift
root=$(cd "$(dirname "$0")/../.." && pwd)
rex=${OPENREX_BINARY:-"$root/bin/openrex"}
dir=$(mktemp -d)
a= b=
cleanup() { for p in "$a" "$b"; do if [ -n "$p" ]; then kill "$p" 2>/dev/null || :; wait "$p" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
start() {
  name=$1 token=$2; shift 2
  mkdir "$dir/$name"
  HOME="$dir/$name" XDG_CONFIG_HOME="$dir/$name" XDG_STATE_HOME="$dir/$name" OPENREX_TOKEN="$token" "$rex" server run \
    --listen "unix://$dir/$name/server.sock" --http-listen 127.0.0.1:0 --restore=false "$@" >"$dir/$name/log" 2>&1 &
  pid=$!
}
origin() {
  for _ in $(seq 1 200); do
    url=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$dir/$1/log")
    if [ -n "$url" ]; then printf '%s' "$url"; return; fi
    kill -0 "$2" && sleep .05 || return 1
  done
  return 1
}
export TEST_RUNNER_OPENREX_TEST_TOKEN=$(openssl rand -hex 16)
export TEST_RUNNER_OPENREX_EAST_TOKEN=$(openssl rand -hex 16)
start west "$TEST_RUNNER_OPENREX_TEST_TOKEN" --browser-pairing; a=$pid
start east "$TEST_RUNNER_OPENREX_EAST_TOKEN"; b=$pid
TEST_RUNNER_OPENREX_TEST_URL=$(origin west "$a"); export TEST_RUNNER_OPENREX_TEST_URL
TEST_RUNNER_OPENREX_EAST_URL=$(origin east "$b"); export TEST_RUNNER_OPENREX_EAST_URL
west() { HOME="$dir/west" OPENREX_TOKEN="$TEST_RUNNER_OPENREX_TEST_TOKEN" OPENREX_URL="$TEST_RUNNER_OPENREX_TEST_URL" "$rex" "$@"; }
east() { HOME="$dir/east" OPENREX_TOKEN="$TEST_RUNNER_OPENREX_EAST_TOKEN" OPENREX_URL="$TEST_RUNNER_OPENREX_EAST_URL" "$rex" "$@"; }
west new Simulator --shell=none -- /bin/sh >/dev/null
west new 'West jobs' --shell=none -- /bin/sh >/dev/null
east new 'East jobs' --shell=none -- /bin/sh -c 'printf "\033]7501;state=blocked:kind=question\007"; exec /bin/sh' >/dev/null
xcodebuild test -project "$root/apps/apple/OpenRex.xcodeproj" -scheme OpenRexMobile -destination "id=$sim" -parallel-testing-enabled NO "$@"
