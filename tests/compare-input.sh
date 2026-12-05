#!/bin/sh
# Compare terminal input and terminal state between the reference server and
# OpenRex, driven by the stock Rex CLI against both: the bytes rex send-key
# delivers for named keys under each keyboard mode a program can ask for
# (cursor and keypad application modes, kitty keyboard flags,
# modifyOtherKeys, alt prefix, backarrow), client.key events with unusual
# keys, modifiers and actions, block.event key, mouse and paste payloads
# and their decoding errors, bracketed and plain paste encoding,
# title_changed events and the title method's owner, and the paged reads'
# (format, blob_read, clipboard_read) argument errors.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-input.XXXXXX)
a= b= ev=
cleanup() { for pid in "$ev" "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state"
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_BLOCK_ID OPENREX_WINDOW_ID OPENREX_SESSION_ID OPENREX_BLOCK OPENREX_WINDOW OPENREX_SESSION OPENREX_TOKEN OPENREX_URL
r() { "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@"; }
start() {
  socket=$1
  if [ "$socket" = reference ]; then
    "$rex" server run --listen "unix://$dir/reference" --restore=false --state-dir "$dir/ref-state" >"$dir/ref.log" 2>&1 & a=$!
    for i in $(seq 1 100); do [ -S "$dir/reference" ] && r server status >/dev/null 2>&1 && break; kill -0 "$a" || exit 1; sleep .05; done
  else
    "$openrex" server run --listen "unix://$dir/candidate" --http-listen 127.0.0.1:0 --restore=false >"$dir/ours.log" 2>&1 & b=$!
    for i in $(seq 1 100); do [ -S "$dir/candidate" ] && r server status >/dev/null 2>&1 && break; kill -0 "$b" || exit 1; sleep .05; done
  fi
}
# The probe puts the terminal in raw mode, writes its first argument (with
# \e for ESC) to ask for keyboard or mouse modes, and prints each read as hex.
cat >"$dir/hex.pl" <<'PERL'
$|=1; system("stty raw -echo"); my $s=$ARGV[0]//""; $s=~s/\\e/\e/g; print $s; print "ready\r\n"; while(sysread(STDIN,$b,4096)){print unpack("H*",$b),"\r\n"}
PERL
probe() { r kill P >/dev/null 2>&1 || :; r new P --shell=none -- /usr/bin/perl "$dir/hex.pl" "$1" >/dev/null; sleep .4; sid=$(r ls --json | jq -r '.sessions[]|select(.label=="P").session_id'); bid=$(r block ls -s P --json | jq -r '.blocks[0].block_id'); }
# A "." byte delimits each step's input (none of the test payloads contains
# one). PTY reads may split or combine writes, including that delimiter.
# Compare the concatenated bytes per step, not the probe's sysread chunks.
reads() {
  sleep .4
  r capture -s P | awk 'NR>1 && NF' | awk '
    BEGIN { g="" }
    {
      for (i=1; i<=length($0); i+=2) {
        b=substr($0,i,2)
        if (b=="2e") { print g; g="" } else { g=g b }
      }
    }
    END { if (g!="") { print "unterminated input: " g; exit 1 } }
  '
}
strip() { sed 's/"[^"]*" failed: //; s/block [0-9a-f]\{6\} has/block ID has/'; }
keys="enter tab shift+tab backspace escape space a A shift+a ctrl+a ctrl+c alt+a alt+shift+a ctrl+alt+a up shift+up ctrl+left alt+right home end insert delete pageup pagedown f1 f2 f5 f12 shift+f1 ctrl+f5 ctrl+enter shift+enter alt+enter ctrl+backspace alt+backspace ctrl+space ctrl+/ ctrl+[ ctrl+2 [Slash] ctrl+[KeyQ] [Numpad1] [NumpadEnter] [NumpadAdd] super+a cmd+a 1 ctrl+1 ctrl+shift+a shift+space ctrl+tab ctrl+escape"
exercise() {
  for mode in '' '\e[?1h\e=' '\e[>1u' '\e[>3u' '\e[>8u' '\e[>31u' '\e[>4;2m' '\e[?1036l' '\e[?67h'; do
    probe "$mode"
    for k in $keys; do r send-key -s P -- "$k" >/dev/null 2>&1 || r send -s P '<err>'; r send -s P .; done
    for k in shift+a ctrl+c up; do r send-key -s P --action release -- "$k" || :; r send -s P .; r send-key -s P --action repeat -- "$k" || :; r send -s P .; done
    echo "## send-key mode $mode"; reads
  done
  probe '\e[>1u'
  for k in '{"key":"key_x","text":"x","action":"press"}' '{"key":"bogus","text":"x"}' '{"key":"","text":"y"}' '{"text":"z"}' \
    '{"key":"key_a","composing":true,"text":"a"}' '{"key":"key_a","unshifted_codepoint":97}' '{"key":"KEY_A","unshifted_codepoint":97}' '{"key":"Escape"}' '{"key":"f25"}' '{"key":"numpad_begin"}' \
    '{"key":"key_a","mods":"ctrl+bogus","unshifted_codepoint":97}' '{"key":"key_a","mods":"control","unshifted_codepoint":97}' '{"key":"key_a","mods":"CTRL","unshifted_codepoint":97}' \
    '{"key":"key_a","mods":"ctrl, alt","unshifted_codepoint":97}' '{"key":"key_a","mods":"option+cmd","unshifted_codepoint":97}' '{"key":"key_a","mods":"command","unshifted_codepoint":97}' \
    '{"key":"key_a","mods":"meta","unshifted_codepoint":97}' '{"key":"key_a","mods":"caps_lock","unshifted_codepoint":97}' '{"key":"key_a","mods":"num_lock+opt","unshifted_codepoint":97}' \
    '{"key":"key_a","text":"a","action":0}' '{"key":"key_a","text":"a","action":1}' '{"key":"key_a","text":"a","action":2}' '{"key":"key_a","text":"a","action":"2"}' \
    '{"key":"key_a","text":"a","action":"\u0070ress"}' '{"key":"key_a","text":"héllo","action":"repeat"}'; do
    r api call client.key "{\"session_id\":\"$sid\",\"key\":$k}" >/dev/null 2>&1 || r send -s P '<err>'; r send -s P .
  done
  echo "## client.key"; reads
  for act in 3 -1 1.0 1e0 '"01"' '"1.0"' '" press"' null true '{}' '[]' '"\u0070x"'; do
    r api call client.key "{\"session_id\":\"$sid\",\"key\":{\"key\":\"key_a\",\"action\":$act}}" 2>&1 | strip
  done
  for ty in key mouse paste; do for pl in 5 null '"x"' '[]' '{"x":"a"}' '{"text":5}' '{"action":true}' '{"action":"1.0"}' '{"action":3}' '{"button":5}' '{"key":5}' '{"mods":5}'; do
    printf '%s %s: ' "$ty" "$pl"; r api call block.event "{\"session_id\":\"$sid\",\"block_id\":\"$bid\",\"event\":{\"type\":\"$ty\",\"payload\":$pl}}" 2>&1 | strip
  done; done
  probe '\e[?1003h\e[?1006h'
  for m in '{"action":"motion","y":1}' '{"action":"press"}' '{"action":"motion","y":1}' '{"action":"press","button":"bogus","y":2}' '{"action":"motion","y":2}' \
    '{"action":"press","buttons":{"right":true},"y":3}' '{"action":"release","buttons":{"right":true}}' '{"action":"press","button":"right","mods":"control,shift"}' \
    '{"action":"release","button":"right"}' '{"action":"motion","x":5,"buttons":{"left":true,"right":true}}' '{"action":"press","button":"four"}' '{"action":"press","button":"eleven"}' \
    '{"action":"press","button":"Left"}' '{"action":1,"button":"middle","pixel":{"x":40,"y":40}}'; do
    r api call block.event "{\"session_id\":\"$sid\",\"block_id\":\"$bid\",\"event\":{\"type\":\"mouse\",\"payload\":$m}}" >/dev/null 2>&1 || r send -s P '<err>'; r send -s P .
  done
  echo "## mouse"; reads
  for mode in '\e[?2004h' ''; do
    probe "$mode"
    for p in '{"text":"hi"}' '{}' '{"text":""}' '{"text":"a\u001b[201~b"}' '{"text":"x\u0003y\u001bz\u007f\u0000q\tr"}' '{"text":"a\r\nb\nc"}' '{"text":"é\u0085\u009bz"}'; do
      r api call block.event "{\"session_id\":\"$sid\",\"block_id\":\"$bid\",\"event\":{\"type\":\"paste\",\"payload\":$p}}" >/dev/null 2>&1 || r send -s P '<err>'; r send -s P .
    done
    echo "## paste mode $mode"; reads
  done
  # Titles: every OSC 0 or 2 is an event with the process that set it, even
  # an unchanged or empty title; a reset clears the title without one.
  # The last sleep before exec keeps the shell's name on the titles: a
  # server reads the process's name a moment after the title, and an
  # immediate exec can have renamed it, a race either server can lose.
  r new T --shell=none -- /bin/sh -c 'sleep 1; printf "\033]2;one\007"; sleep .3; printf "\033]0;\007"; sleep .3; printf "\033]2;two\007\033c"; sleep .3; printf "\033]2;three\033\\\033]2;three\007"; sleep .3; exec sleep 600' >/dev/null
  r events -s T --json >"$dir/events.$socket" 2>/dev/null & ev=$!
  sleep 2.5
  r block call -s T title | sed -E 's/"pid":[0-9]+/"pid":N/'
  r block call -s T reset; r block call -s T title
  sleep .3; kill "$ev" 2>/dev/null; wait "$ev" 2>/dev/null || :; ev=
  jq -c 'select(.type=="session_event")|.payload.event|select(.type=="block_event" and .payload.name=="title_changed")|.payload.payload' "$dir/events.$socket" | sed -E 's/"pid":[0-9]+/"pid":N/'
  # Paged reads: argument errors, and blob_read's reply.
  r block call -s T format '{"format":"text","max_bytes":10}' | jq -c '{id,total,eof}'
  for c in 'format {"max_bytes":-1,"format":"bogus"}' 'blob_read {}' 'blob_read {"id":1,"offset":-1,"max_bytes":-2}' 'blob_read {"max_bytes":-2}' 'blob_read {"id":-1}' 'blob_read {"id":1.5}' \
    'blob_read {"id":18446744073709551615}' 'blob_read {"id":99}' 'clipboard_read {"offset":-3}' 'clipboard_read {"max_bytes":-5}' 'clipboard_read {"id":9223372036854775808}' 'clipboard_read {}'; do
    r block call -s T $c 2>&1 | strip | jq -c 'if type=="object" then del(.data) else . end' 2>/dev/null || r block call -s T $c 2>&1 | strip
  done
}
start reference; exercise >"$dir/baseline" 2>&1 || { cat "$dir/baseline"; exit 1; }
kill "$a"; wait "$a" 2>/dev/null || :; a=
start candidate; exercise >"$dir/interop" 2>&1 || { cat "$dir/interop"; exit 1; }
diff "$dir/baseline" "$dir/interop" || { echo '--- reference ---'; cat "$dir/baseline"; echo '--- openrex ---'; cat "$dir/interop"; exit 1; }
echo 'Terminal input matched Rex: send-key bytes under every keyboard mode, client.key keys, modifiers and actions, block.event key, mouse and paste payloads and errors, paste encoding, title_changed events and owners, and paged-read argument errors.'
