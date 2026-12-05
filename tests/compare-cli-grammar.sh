#!/bin/sh
# Run one command sequence through the stock Rex CLI against the reference
# server and through openrex against OpenRex. Compare normalized stdout,
# stderr and exit status of every command, including error cases.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
dir=$(mktemp -d /tmp/openrex-grammar.XXXXXX)
a= b=
cleanup() { for pid in "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
export HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state" XDG_DATA_HOME="$dir/data" XDG_RUNTIME_DIR="$dir/run"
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

# Setup always uses the stock CLI, so both servers start from the same state.
s() { "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@" </dev/null >/dev/null; }
c() { if [ "$side" = reference ]; then "$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" "$@"; else "$openrex" "$@"; fi; }
# Record one command. IDs, ID suffixes, host IDs and the program name differ
# between the two runs by construction.
t() {
  status=0
  c "$@" </dev/null >"$dir/out" 2>"$dir/err" || status=$?
  printf '$ %s\n' "$*"
  for f in out err; do
    printf -- '-- %s\n' "$f"
    sed -E -e '/\(OpenRex only\)/d' \
      -e 's/(session|window|block|client|layer|split):[0-9a-f-]{36}/\1:ID/g' \
      -e 's/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/UUID/g' \
      -e 's/(^|[^0-9A-Za-z])[0-9a-f]{6}([^0-9A-Za-z]|$)/\1SHORT\2/g' \
      -e 's/OpenRex/Rex/g; s/openrex/rex/g' "$dir/$f"
  done
  printf -- '-- exit %s\n' "$status"
}
exercise() {
  s new Work --shell=none -- /bin/cat
  s new Other --shell=none -- /bin/cat
  s window rename -s Work Main; s window rename -s Other OtherTab
  s block rename -s Work Base
  s run -s Work --split=right --label Right --shell=none -- /bin/cat
  s run -s Work --split=below --label Bottom --shell=none -- /bin/cat
  s window new -s Work Two --shell=none -- /bin/cat
  s block rename -s Work -w Two TwoBlock
  s window focus -s Work Main

  t ls; t ls --short=false; t ls -q; t ls --json; t list -q; t ls extra
  t session ls --json -q; t session bogus
  t window ls -s Work; t window ls; t window ls -A; t window ls -q -s Work
  t window ls --json -A; t window ls -s Nope; t window ls x
  t block ls -s Work; t block ls -A; t block ls -s Work -w Main --short=false
  t block ls -q -s Work; t block ls -w 1; t block ls -A --json; t block ls -s Nope
  t window inspect -s Work Main; t window inspect -s Work Two; t window inspect; t window inspect a b
  t session inspect Nope; t session inspect a b

  t zoom -s Work Right; t window inspect -s Work Main
  t zoom -s Work; t window inspect -s Work Main
  t zoom -s Work --on; t zoom -s Work --on; t zoom -s Work --off; t window inspect -s Work Main
  t block zoom -s Work -b Bottom --on; t block zoom -s Work Bottom --off
  t zoom -s Work --on --off; t zoom Right Bottom -s Work; t zoom -b Right Bottom -s Work
  t zoom Missing -s Work; t zoom; t zoom -s Missing; t zoom -s Work -w Nope; t zoom --json

  t swap -s Work Right Bottom; t window inspect -s Work Main
  t block swap -s Work Right Bottom; t swap -s Work Right; t swap a b c
  t swap -s Work Right Right; t swap -s Work Right Nope; t swap -s Work Right TwoBlock

  t move -s Work Right left Bottom --ratio 30; t window inspect -s Work Main
  t block move -s Work Right below Base; t move -s Work Right right Bottom --ratio=70
  t move -s Work Right diag Bottom; t move -s Work Right left Bottom --ratio 0
  t move -s Work Right left Bottom --ratio 100; t move -s Work Right left Bottom --ratio x
  t move -s Work Right left Right; t move; t move a; t move a b c d; t move -s Nope a left b

  t block focus -s Work Bottom; t focus -s Work Right; t focus Nope -s Work; t focus
  t focus a b; t focus right -w 1 -s Work; t focus Main --wrap -s Work; t focus next -s Work --wrap
  t window focus -s Work Two; t window focus next -s Work --wrap; t window focus Main --wrap -s Work
  t window focus a b; t window focus -s Work 7; t block focus a b

  t window move -s Work Two --index 1; t window ls -s Work; t window move -s Work Two --after Main
  t window ls -s Work; t window move -s Work; t window move -s Work Two --index 0
  t window move -s Work --focus --index 1; t window move -s Work --before 1 --after 2
  t window move -s Work Two --to Work; t window move -s Work Two --after Nope; t window move -s Work Two --to Nope
  t window move -s Work Main --before Main

  t session rename Other Renamed; t ls; t session rename; t session rename a b c
  t session move Renamed --index 1; t ls; t session move Renamed --after Work; t ls
  t session move Renamed --before Work; t ls; t session move Work --index 99; t ls
  t session move; t session move Work --before Work; t session move Work --index 0
  t session move Work --index 1 --after Renamed; t session move Nope --index 1; t session move Work --after Nope
  t session move a b --index 1; t session move -s x

  t window rename -s Work Two Second; t block rename -s Work Bottom Lower; t block ls -s Work
  t window rename -s Work; t block rename a b c
  t window new -s Work Third --focus=false --shell=none -- /bin/cat; t window ls -s Work
  t window new -s Work Z --shell=none; t window new -s Work a b
  t window close -s Work Third Nope; t window close -s Work Third; t window close; t window ls -s Work
  t block close -s Work Lower; t block close; t block close -s Work Nope; t block ls -s Work

  s new Dup --shell=none -- /bin/cat; s new Dup --shell=none -- /bin/cat
  t session inspect Dup; t kill Dup; t kill; t kill Nope Work; t session kill Nope
  # Rex 1.0.1 stubs these three: they fail before connecting, with their
  # own help and flag errors intact.
  t resize; t resize x; t resize a b; t resize --bogus; t resize -b x; t resize --help
  t block new; t block new shell; t block new --bogus; t block new --json; t block new -h
  t block stream; t block stream b; t block stream b r x; t block stream -s x; t block stream --help
  # Help flags take a boolean value, and an unknown command still parses
  # the global flags first.
  t nonsense --help; t nonsense x -h; t nonsense --bogus --help; t nonsense -- --help; t nonsense --help=false
  t nonsense --timeout 3s --help; t ls --help=0; t ls -h=true; t ls -h=x; t ls --help=; t serve extra
  t server stop extra; t server stop --if-idle --bogus; t server stop --if-idle
  for id in $("$rex" --autostart=false --timeout 5s -S "unix://$dir/$socket" ls -q); do s kill "$id"; done
  t ls; t server stop --if-idle
}
side=reference; socket=reference; exercise >"$dir/reference.txt"
side=openrex; socket=candidate; exercise >"$dir/openrex.txt"
if ! diff -u "$dir/reference.txt" "$dir/openrex.txt"; then
  echo 'CLI grammar differs from Rex (diff above: - reference, + openrex).' >&2
  exit 1
fi
echo "CLI grammar matched Rex across $(grep -c '^\$ ' "$dir/reference.txt") commands: stdout, stderr and exit status."
