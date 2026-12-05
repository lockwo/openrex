#!/bin/sh
# Run the control-surface audit: tests/audit generates, from the reference
# server's own method descriptions (its /api/help), a valid request and one
# malformed
# wrong types, nulls, bad enums, out-of-range numbers, unknown keys, targets
# that don't exist, wrong-kind and malformed IDs), sends them over
# rex.control.v1 to the reference server and to OpenRex against an identical
# fixture, and diffs the responses and events after normalizing IDs,
# timestamps, pids, paths, hashes and versions. tests/audit/allowlist.json
# names the genuinely unmatched features it skips, with a reason each.
#
# Usage: compare-audit.sh REX OPENREX [FILTER [AUDIT FLAGS...]]
# such as -revision 0 (say hello at API revision 0) or -handshake.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}; filter=${3:-}
shift 2; [ $# -gt 0 ] && shift
dir=$(mktemp -d /tmp/openrex-audit.XXXXXX)
trap 'chmod -R u+w "$dir" 2>/dev/null; rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM
here=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
# Build with the caller's Go caches, before HOME moves into the test.
(cd "$here" && go build -p 2 -o "$dir/audit" ./tests/audit)
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state" XDG_RUNTIME_DIR="$dir/run" REX_RUNTIME_DIR="$dir/rexrun"
mkdir -p "$XDG_RUNTIME_DIR" "$REX_RUNTIME_DIR"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_BLOCK_ID OPENREX_WINDOW_ID OPENREX_SESSION_ID OPENREX_BLOCK OPENREX_WINDOW OPENREX_SESSION OPENREX_TOKEN OPENREX_URL
[ -n "$filter" ] && set -- -filter "$filter" "$@"
# The method descriptions come from a short-lived reference server.
"$rex" server run --listen "unix://$dir/help.sock" --restore=false --state-dir "$dir/help-state" >/dev/null 2>&1 & help_pid=$!
for i in $(seq 1 100); do [ -S "$dir/help.sock" ] && break; sleep .05; done
curl -fsS --unix-socket "$dir/help.sock" http://rex/api/help >"$dir/help.json"
kill "$help_pid"; wait "$help_pid" 2>/dev/null || :
"$dir/audit" -reference "$rex" -openrex "$openrex" -methods "$dir/help.json" -allowlist "$here/tests/audit/allowlist.json" -dir "$dir/work" "$@"
