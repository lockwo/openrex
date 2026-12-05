#!/bin/sh
# Compare how Rex and OpenRex serve clients at older API revisions: first
# the handshake (hellos at every kind of revision, valid and malformed),
# then the control-surface audit with every connection saying hello at each
# revision, for the methods whose shapes or availability changed between
# revisions (internal/apihistory/history.json) and those that carry the
# changed events.
#
# Usage: compare-revisions.sh REX OPENREX [REVISION...]
# The default revisions are 0, Rex.app 1.0.0's 24, and those around each
# change.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
shift 2
[ $# -gt 0 ] || set -- 0 5 9 16 20 24 25 29 30
here=$(CDPATH='' cd -- "$(dirname "$0")" && pwd)
methods='^(server\.(status|stop|apple|tailscale|pairing)|session\.(bootstrap|attach|view|create|new_split|new_block|new_layer|new_window|close_window|destroy|set_layer_state|transfer_window|zoom_block|float_block|focus_block|move_block|swap_blocks|close_layer)|block\.(close|method)|client\.(undo_close|list|inspect)|focus_history\.|com\.superlogical\.(terminal\.(format|modes|blob_read|ports|program_resume_records|upload_begin|download_begin)|tunnel\.info|fs\.|onboarding\.))'
failed=
echo "== handshake"
"$here/compare-audit.sh" "$rex" "$openrex" '' -handshake || failed="$failed handshake"
for rev in "$@"; do
	echo "== revision $rev"
	"$here/compare-audit.sh" "$rex" "$openrex" "$methods" -revision "$rev" || failed="$failed $rev"
done
if [ -n "$failed" ]; then
	echo "compare-revisions: differences at:$failed"
	exit 1
fi
echo "compare-revisions: no differences"
