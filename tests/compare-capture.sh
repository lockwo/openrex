#!/bin/sh
# Compare what rex capture and a terminal's clipboard and dropped files give
# between the reference Rex server and OpenRex: the stock CLI against Rex,
# the stock CLI against OpenRex, and openrex against OpenRex. Programs print
# fixed content: every kind of style, colors and links, wide, combining and
# joined characters at the edge of the screen, tabs, a line longer than the
# screen many times over, scrollback longer than a format page and longer
# than a terminal keeps, the alternate screen, a screen reflowed by a
# resize, and erased scrollback.
# Each is captured in text, HTML and VT, with --trim and --unwrap. Programs
# also copy text with OSC 52 in every form a terminal meets, and the script
# records the clipboard_written events and what clipboard_read pages give.
# Last, files dropped on a terminal with awkward names: what the terminal
# types, with and without bracketed paste.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
rex=$(cd "$(dirname "$rex")" && pwd)/$(basename "$rex"); openrex=$(cd "$(dirname "$openrex")" && pwd)/$(basename "$openrex")
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d /tmp/openrex-capture.XXXXXX); chmod 700 "$dir"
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

start() {
  D=$dir/$run; mkdir -p "$D/home" "$D/run"; chmod 700 "$D" "$D/run"
  rm -f "$D/sock"
  if [ "$run" = ref ]; then
    (cd "$D/home"; HOME="$D/home" XDG_RUNTIME_DIR="$D/run" exec "$rex" server run --listen "unix://$D/sock" --restore=false --state-dir "$D/state") >"$D/server.log" 2>&1 & server_pid=$!
  else
    (cd "$D/home"; HOME="$D/home" XDG_RUNTIME_DIR="$D/run" exec "$openrex" server run --listen "unix://$D/sock" --http-listen 127.0.0.1:0 --restore=false --state-dir "$D/state") >"$D/server.log" 2>&1 & server_pid=$!
  fi
  pids="$pids $server_pid"
  url=
  for i in $(seq 1 200); do
    url=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$D/server.log")
    [ -S "$D/sock" ] && { [ "$run" = ref ] || [ -n "$url" ]; } && break; sleep .05
  done
  [ -S "$D/sock" ] || { cat "$D/server.log" >&2; exit 1; }
}
# s sets up through the stock CLI; c runs the CLI under test.
s() { HOME="$D/home" "$rex" --autostart=false --timeout 5s -S "unix://$D/sock" "$@" </dev/null; }
c() {
  (export HOME="$D/home"
  if [ "$run" = openrex ]; then export OPENREX_URL="$url"; exec "$openrex" "$@"; fi
  exec "$rex" --autostart=false --timeout 20s -S "unix://$D/sock" "$@")
}
norm() {
  sed -E -e 's#/[^ ~]*/uploads/[0-9]+-[0-9a-f]{16}/[0-9a-f-]{36}/[0-9a-f-]{36}/#UP/#g' \
    -e "s#$D#D#g" -e 's/(session|window|block|client|layer):[0-9a-f-]{36}/\1:ID/g' \
    -e 's/control-[0-9]+/control-N/g; s/OpenRex/Rex/g; s/openrex/rex/g'
}
t() {
  st=0
  c "$@" </dev/null >"$D/out" 2>"$D/err" || st=$?
  printf '$ %s\n' "$*" | norm
  for f in out err; do printf -- '-- %s\n' "$f"; norm <"$D/$f"; done
  printf -- '-- exit %s\n' "$st"
}
# show runs a program in a new session of its own, of the given size, and
# waits until it prints "@end".
show() {
  name=$1 cols=$2 rows=$3; shift 3
  printf '%s\n' "$@" >"$D/$name.sh"; printf 'printf "@end"; exec sleep 1000\n' >>"$D/$name.sh"
  s new "$name" --shell=none -- /bin/sh -c "stty cols $cols rows $rows; sleep .3; exec /bin/sh '$D/$name.sh'" >/dev/null
  for i in $(seq 1 400); do c capture -s "$name" --trim 2>/dev/null | grep -q '@end' && return; sleep .05; done
  echo "$name never ended"
}
# every captures a session in each format and with each option.
every() {
  for form in text html vt; do
    for opt in "" --trim --unwrap "--trim --unwrap"; do
      # shellcheck disable=SC2086
      t capture -s "$1" --format "$form" $opt
    done
  done
}

styles() {
  echo "## styles, colors and links"
  show Style 60 12 \
    "printf '\\033[1mbold\\033[22m \\033[2mfaint\\033[22m \\033[3mitalic\\033[23m \\033[4munder\\033[24m \\033[4:3mcurly\\033[4:0m \\033[21mdouble\\033[24m \\033[5mblink\\033[25m \\033[7minverse\\033[27m \\033[8mhidden\\033[28m \\033[9mstrike\\033[29m \\033[53mover\\033[55m\\n'" \
    "printf '\\033[31mred\\033[39m \\033[92mbright\\033[39m \\033[38;5;208m208\\033[39m \\033[38;2;10;200;30mrgb\\033[39m \\033[44mbg\\033[49m \\033[48;5;99mbg99\\033[49m \\033[48;2;1;2;3mbgrgb\\033[0m\\n'" \
    "printf '\\033[4;58;5;196mulcolor\\033[0m \\033[1;3;4;31;47mall\\033[0m \\033[38:2::1:2:3mcolon\\033[0m\\n'" \
    "printf '\\033]8;id=a;https://example.com/a\\033\\\\link\\033]8;;\\033\\\\ plain \\033]8;;file:///tmp/x\\007file\\033]8;;\\007 \\033]8;;javascript:alert(1)\\033\\\\js\\033]8;;\\033\\\\\\n'" \
    "printf 'tab\\there\\tand\\tthere\\n\\033[3Cmoved\\033[1;50Hfar\\n\\n\\n'"
  every Style
}

wide() {
  echo "## wide, combining and joined characters"
  show Wide 20 10 \
    "printf '日本語のテキスト\\n'" "printf '123456789012345678日本\\n'" "printf '1234567890123456789日\\n'" \
    "printf 'e\\314\\201 a\\314\\202\\314\\203 \\360\\237\\221\\215\\360\\237\\217\\275 \\360\\237\\221\\250\\342\\200\\215\\360\\237\\221\\251\\342\\200\\215\\360\\237\\221\\247\\n'" \
    "printf '\\360\\237\\207\\257\\360\\237\\207\\265 \\342\\235\\244\\357\\270\\217 \\342\\230\\272\\357\\270\\216 x\\n'" \
    "printf '\\033[31m色\\033[42m付き\\033[0m\\n'"
  every Wide
}

long() {
  echo "## a line many screens long"
  show Long 40 8 "i=0; while [ \$i -lt 250 ]; do printf 'word%03d ' \$i; i=\$((i+1)); done; printf '\\n'" "printf 'short\\n'"
  for opt in "" --unwrap "--unwrap --trim"; do
    # shellcheck disable=SC2086
    st=0; c capture -s Long $opt >"$D/out" 2>"$D/err" || st=$?
    printf '$ capture %s: %s lines, %s bytes, md5 %s, exit %s\n' "$opt" "$(wc -l <"$D/out" | tr -d ' ')" "$(wc -c <"$D/out" | tr -d ' ')" "$(md5 -q "$D/out")" "$st"; head -c 120 "$D/out"; echo; cat "$D/err"
  done
  t capture -s Long --unwrap --format html | cut -c1-200 | tail -5
}

scrollback() {
  # More than one format page (983040 bytes) of scrollback, below the
  # 64 MiB a terminal keeps. HTML starts a new <div> at each Ghostty page,
  # whose row count depends on the platform's memory page size, as Rex's
  # does: both link the same native libghostty-vt.
  echo "## more scrollback than one format page"
  show Big 80 24 "seq -f '%08.0f-scrollback-line-text' 1 60000"
  for form in text html vt; do
    st=0; c capture -s Big --format "$form" >"$D/out" 2>"$D/err" || st=$?
    printf '$ capture --format %s: %s lines, %s bytes, md5 %s, exit %s\n' "$form" "$(wc -l <"$D/out" | tr -d ' ')" "$(wc -c <"$D/out" | tr -d ' ')" "$(md5 -q "$D/out")" "$st"
    head -3 "$D/out" | cut -c1-200; tail -3 "$D/out" | cut -c1-200; cat "$D/err"
  done
  # Past the 64 MiB limit Ghostty drops whole pages, so which line is
  # first depends on the same page size.
  echo "## more scrollback than a terminal keeps"
  show Huge 80 24 "seq 1 160000"
  for form in text html vt; do
    st=0; c capture -s Huge --format "$form" >"$D/out" 2>"$D/err" || st=$?
    printf '$ capture --format %s: %s lines, %s bytes, md5 %s, exit %s\n' "$form" "$(wc -l <"$D/out" | tr -d ' ')" "$(wc -c <"$D/out" | tr -d ' ')" "$(md5 -q "$D/out")" "$st"
    head -3 "$D/out" | cut -c1-200; tail -3 "$D/out" | cut -c1-200; cat "$D/err"
  done
  s kill Huge >/dev/null
  echo "-- styled lines take more room"
  show Styled 80 24 "i=0; while [ \$i -lt 40000 ]; do printf '\\033[3%dm%06d \\033[1;4mstyled\\033[0m \\033[38;2;%d;9;9mtext\\033[0m\\n' \$((i%8)) \$i \$((i%256)); i=\$((i+1)); done"
  st=0; c capture -s Styled --trim >"$D/out" 2>"$D/err" || st=$?
  printf '$ capture: %s lines, md5 %s, exit %s\n' "$(wc -l <"$D/out" | tr -d ' ')" "$(md5 -q "$D/out")" "$st"; head -2 "$D/out"; cat "$D/err"
  s kill Big Styled >/dev/null
  echo "-- erased scrollback and screen"
  show Erase 30 6 "seq 1 40" "printf '\\033[3J'" "printf 'after 3J\\n'"
  t capture -s Erase
  show Erase2 30 6 "seq 1 40" "printf '\\033[2J\\033[Hafter 2J\\n'"
  t capture -s Erase2; t capture -s Erase2 --trim
}

screens() {
  echo "## the alternate screen"
  show Alt 30 6 "seq 1 12" "printf '\\033[?1049h\\033[Halt one\\nalt two\\n'"
  every Alt
  s block call -s Alt modes | jq -c .screen
  show Alt2 30 6 "seq 1 12" "printf '\\033[?1049hon alt\\n'" "printf '\\033[?1049l'" "printf 'back\\n'"
  t capture -s Alt2; t capture -s Alt2 --format vt
  show Alt47 30 6 "printf 'main\\n\\033[?47hon 47\\n\\033[?47l'"
  t capture -s Alt47
  echo "## a resize reflows the screen"
  show Flow 30 6 "printf 'abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH\\n'" "printf '日本語日本語日本語日本語日本語日本\\n'" "seq 1 3"
  t capture -s Flow
  s block call -s Flow resize '{"columns":12,"rows":5}' >/dev/null; sleep .3
  t capture -s Flow; t capture -s Flow --unwrap
  s block call -s Flow resize '{"columns":50,"rows":8}' >/dev/null; sleep .3
  t capture -s Flow; t capture -s Flow --unwrap --trim
  echo "## capture errors"
  t capture -s Nope; t capture --format md -s Flow; t capture -s Flow -b nope; t capture -s Flow extra
  s kill Style Wide Long Erase Erase2 Alt Alt2 Alt47 Flow >/dev/null
}

clip() {
  echo "## text programs copy with OSC 52"
  # The program prints each file that appears in clip/, in turn.
  mkdir -p "$D/clip"; n=0
  s new Clip --shell=none -- /bin/sh -c "cd '$D/clip'; while :; do for f in *.in; do [ -e \"\$f\" ] && cat \"\$f\" && mv \"\$f\" \"\$f.done\"; done; sleep .05; done" >/dev/null
  c events -s Clip --json >"$D/ev" 2>/dev/null &
  ev=$!; sleep .5
  w() { n=$((n + 1)); printf '%s' "$1" >"$D/clip/$n.tmp"; mv "$D/clip/$n.tmp" "$D/clip/$n.in"; for i in $(seq 1 100); do [ -e "$D/clip/$n.in.done" ] && break; sleep .05; done; sleep .25; }
  b64() { printf '%s' "$1" | base64 | tr -d '\n'; }
  w "$(printf '\033]52;c;%s\007' "$(b64 hello)")"
  w "$(printf '\033]52;;%s\033\\' "$(b64 'st terminated')")"
  w "$(printf '\033]52;p;%s\007' "$(b64 'primary é')" | tr -d =)"
  w "$(printf '\033]52;s0;%s\007' "$(b64 several)")"
  w "$(printf '\033]52;cs;%s\007' "$(b64 two)")"
  w "$(printf '\033]52;c;!!!\007')"
  w "$(printf '\033]52;c;\007')"
  w "$(printf '\033]52;c;?\007')"
  w "$(printf '\033]52;c;%s\030' "$(b64 cancelled)")"
  w "$(printf '\033]52;c;%s\033[31m' "$(b64 interrupted)")"
  w "$(printf '\033]52;c;%s\007' "$(printf '\377\376' | base64)")"
  w "$(printf '\033]52;c;%s\007\033]52;c;%s\007\033]52;c;%s\007' "$(b64 one)" "$(b64 two)" "$(b64 three)")"
  head -c 70000 /dev/zero | tr '\0' b >"$D/big"
  w "$(printf '\033]52;c;%s\007' "$(base64 <"$D/big" | tr -d '\n')")"
  w "$(printf '\033]52;c;%s\007' "$(b64 'line one
line two	tab "quoted" \back')")"
  sleep .5
  last=$(jq -r 'select(.payload.event.payload.name=="clipboard_written")|.payload.event.payload.payload.id' "$D/ev" | tail -1)
  echo "-- clipboard_read"
  for a in '{}' '{"id":0}' '{"max_bytes":5}' '{"offset":3,"max_bytes":4}' '{"offset":69990}' '{"offset":80000}' '{"id":1}' '{"id":99}' \
      '{"offset":-1}' '{"max_bytes":-1}' '{"id":-1}' '{"bogus":1}' '{"max_bytes":2000000}' '{"max_bytes":3}'; do
    for id in "" 1 "$((${last:-1} - 1))"; do
      a2=$a; [ -z "$id" ] || a2=$(printf '%s' "$a" | jq -c --argjson i "$id" '. + {id:$i}')
      st=0; c block call -s Clip clipboard_read "$a2" >"$D/out" 2>"$D/err" || st=$?
      printf '%s [%s] ' "$a2" "$st"; jq -c '{id, data: (.data|if length > 40 then (.[0:20] + "..." + (length|tostring)) else . end), total, eof}' "$D/out" 2>/dev/null | tr -d '\n'; norm <"$D/err"; echo
    done
  done
  kill "$ev" 2>/dev/null || :; wait "$ev" 2>/dev/null || :
  echo "-- events"
  jq -c 'select(.payload.event.payload.name=="clipboard_written")|.payload.event.payload.payload|.text |= (if . == null then null elif length > 40 then (.[0:20] + "..." + (length|tostring)) else . end)' "$D/ev"
  echo "-- what a program asking for the clipboard hears"
  s new Ask --shell=none -- /bin/sh -c "stty raw -echo min 0 time 15; printf '\\033]52;c;?\\007\\033]52;p;?\\033\\\\\\033[c'; dd bs=1 count=200 2>/dev/null | od -c > '$D/asked'; sleep 1000" >/dev/null
  for i in $(seq 1 100); do [ -s "$D/asked" ] && break; sleep .05; done; sleep 2; sed 's/^[0-7]* *//' "$D/asked"
  s kill Clip Ask >/dev/null
}

drops() {
  echo "## files dropped on a terminal"
  s new Drop --shell=none -- /bin/sh -c "stty raw -echo; cat > '$D/typed'" >/dev/null; sleep .5
  names="plain.txt,sp ace.txt,q'x\"y\$z\`w*?|()&;<>#!~[]{}.txt,c^a+r%e@t:x.txt,$(printf 'tab\there\001.txt'),$(printf 'z\342\200\213w\342\200\214j\342\200\215\302\255\342\200\256\356\200\200.txt'),$(printf 'L%.0s' $(seq 1 300)).txt,$(printf 'M%.0s' $(seq 1 300)).$(printf 'e%.0s' $(seq 1 40)),$(printf '\303\251%.0s' $(seq 1 200)).md,a/b/c.txt,back\\slash.txt,$(printf '\033[31mred'),..,"
  printf '%s' "$names" | tr ',' '\n' | while IFS= read -r n; do
    printf -- '-- %s: ' "$n" | od -c | sed 's/^[0-7]* *//' | tr -s ' \n' ' '; echo
    "$app" -socket "$D/sock" -upload "$n=x" </dev/null | norm
  done
  "$app" -socket "$D/sock" -upload "one=1,two words=2,three=3" | norm
  sleep .5; s kill Drop >/dev/null
  norm <"$D/typed" | od -c | sed 's/^[0-7]* *//'
  echo "-- with bracketed paste"
  s new Drop2 --shell=none -- /bin/sh -c "stty raw -echo; printf '\\033[?2004h'; cat > '$D/typed2'" >/dev/null; sleep .5
  "$app" -socket "$D/sock" -upload "in brackets.txt=x" | norm
  "$app" -socket "$D/sock" -upload "a=1,b=2" | norm
  sleep .5; s kill Drop2 >/dev/null
  norm <"$D/typed2" | od -c | sed 's/^[0-7]* *//'
}

exercise() {
  start
  styles; wide; long; scrollback; screens; clip; drops
  kill "$server_pid"; wait "$server_pid" 2>/dev/null || :
}
for run in ref stock openrex; do exercise >"$dir/$run.txt" 2>&1; done
status=0
for run in stock openrex; do
  if ! diff -u "$dir/ref.txt" "$dir/$run.txt"; then
    echo "Capture, clipboard and drops differ from Rex for $run (diff above: - reference, + $run)." >&2; status=1
  fi
done
[ "$status" = 0 ] && echo "Capture, clipboard and dropped files matched Rex across $(grep -c '^\$ ' "$dir/ref.txt") captures for the stock CLI and openrex."
exit "$status"
