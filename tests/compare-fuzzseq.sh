#!/bin/sh
# Smoke-run the stateful differential fuzzer for a few fixed seeds:
# tests/fuzzseq starts the reference server and OpenRex side by side, applies
# the same random sequence of steps to both through the stock Rex CLI and
# the control API (sessions, windows, splits, floating layers, detaching,
# moving, swapping, zooming and focusing blocks, renames, input, captures,
# closes and undo, waits, event streams, status and list calls), and after
# every step compares the answers, the events and a snapshot of the state,
# normalized as the audit does. A difference is shrunk to a minimal
# sequence and written to /tmp/fuzzseq/repro-SEED.txt; rerun it with
# go run ./tests/fuzzseq -rex REX -openrex OPENREX -replay FILE.
#
# Usage: compare-fuzzseq.sh REX OPENREX
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-fuzzseq.XXXXXX)
trap 'rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM
here=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
(cd "$here" && go build -p 2 -o "$dir/fuzzseq" ./tests/fuzzseq)
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_BLOCK_ID OPENREX_WINDOW_ID OPENREX_SESSION_ID OPENREX_BLOCK OPENREX_WINDOW OPENREX_SESSION OPENREX_TOKEN OPENREX_URL
# The fuzzer gives each server its own HOME and XDG directories and sources
# isolate-shell.sh for the terminals' shells.
"$dir/fuzzseq" -rex "$rex" -openrex "$openrex" -seeds 8-11 -steps 40 -jobs 2 -shrink-time 3m -isolate "$here/tests/isolate-shell.sh"
