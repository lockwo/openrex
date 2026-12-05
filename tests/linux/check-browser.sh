#!/bin/sh
# Usage (as root, in the VM): sh tests/linux/check-browser.sh REX OPENREX
# Compares what programs in a pane see of BROWSER and the rex-open helper,
# with the server started under several environments, and what the helper
# itself does, between Rex and OpenRex.
set -eu
rex=${1:?path to Rex}; openrex=${2:?path to OpenRex}
dir=$(mktemp -d /tmp/check-browser.XXXXXX)
chown alice "$dir"
trap 'rm -rf "$dir"' EXIT
cat >"$dir/pane.sh" <<'EOF'
echo "BROWSER=${BROWSER-<unset>}"
for n in rex-open openrex-open; do p=$(command -v "$n" || :); [ -n "$p" ] && echo "$n: $(dirname "$p" | sed "s#$HOME#~#") $(readlink "$p" >/dev/null && echo link || echo file)"; done
echo "PATH has bin dir: $(printf %s "$PATH" | tr : '\n' | grep -c "^$BIN_DIR\$")"
exit 0
EOF
chmod 755 "$dir/pane.sh"

scenario() {
  B=$1; name=$2
  # Rex sets BROWSER only when its helper, a link named rex-open, sits next
  # to the binary; the packages ship none.
  helper=$(dirname "$B")/$name-open
  for link in no yes; do
  [ "$link" = yes ] && ln -sf "$(basename "$B")" "$helper"
  for envset in "" "REX_BROWSER=off" "BROWSER=firefox" "BROWSER=" "REX_BROWSER=on"; do
    echo "## helper link: $link, server environment: ${envset:-(none)}"
    h=$dir/$name-home; rm -rf "$h"; mkdir -p "$h"; chown alice "$h"
    runuser -u alice -- env -i HOME="$h" USER=alice SHELL=/bin/sh PATH=/usr/bin:/bin XDG_RUNTIME_DIR="$h/run" XDG_CONFIG_HOME="$h/config" BIN_DIR="$(dirname "$B")" $envset sh -c '
      B=$1 d=$2 n=$3
      mkdir -m 700 "$XDG_RUNTIME_DIR"
      if [ "$n" = rex ]; then
        "$B" server run --listen "unix://$d/$n.sock" --restore=false >"$d/$n.log" 2>&1 &
        c() { "$B" --autostart=false -S "unix://$d/$n.sock" "$@"; }
      else
        "$B" server run --listen "unix://$d/$n.sock" --http-listen 127.0.0.1:0 --restore=false >"$d/$n.log" 2>&1 &
        c() { OPENREX_URL=$(awk "/ OpenRex web client /{for(i=1;i<=NF;i++)if(\$i~/^url=/){print substr(\$i,5);exit}}" "$d/$n.log") "$B" "$@"; }
      fi
      pid=$!
      for _ in $(seq 1 100); do [ -S "$d/$n.sock" ] && grep -q "server ready" "$d/$n.log" && break; sleep .05; done
      c new work --shell=none -- /bin/sh >/dev/null
      c run -s work --label p --keep-open --shell=none --wait -- /bin/sh "$d/pane.sh" >/dev/null
      c capture -b p --trim
      kill $pid; wait $pid 2>/dev/null || :
    ' sh "$B" "$dir" "$name"
  done
  done
  rm -f "$helper"
}

scenario "$rex" rex | sed -e "s#$(dirname "$rex")#BINDIR#g" >"$dir/rex.txt"
scenario "$openrex" openrex | sed -e "s#$(dirname "$openrex")#BINDIR#g" -e 's/openrex/rex/g' >"$dir/openrex.txt"
if diff -u "$dir/rex.txt" "$dir/openrex.txt"; then
  echo "BROWSER and rex-open in panes matched Rex across $(grep -c '^## ' "$dir/rex.txt") server environments"
else
  exit 1
fi
