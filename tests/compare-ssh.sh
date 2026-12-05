#!/bin/sh
# Compare how the reference Rex CLI and OpenRex reach a server through an
# ssh:// endpoint, with a fake ssh on PATH: no network. The fake records the
# remote command of each run and answers as the scenario says, so the
# scenarios cover every way ssh, the remote shell, the remote program and
# the forward can fail, the stdio bridge Rex falls back to, and a connection
# that works through a forward and through the bridge.
#
# A scenario sets, for the Nth ssh run, CODE_N (exit status), ERR_N
# (printf format written to standard error), OUT_N (to standard output) and
# SLEEP_N (seconds to wait before exiting); CODE, ERRTXT, OUTTXT and SLEEP
# apply to every run. LIVE_N=1 makes the run real: a forward proxies its
# local socket to the remote one, and dial-stdio runs the CLI under test
# against its own server.
#
# Only what must differ is normalized: the program's name (rex, openrex,
# OpenRex), temporary paths, the remote programs Rex alone looks for
# (the macOS app bundle's), and wording Go's HTTP client picks by timing.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
rex=$(cd "$(dirname "$rex")" && pwd)/$(basename "$rex"); openrex=$(cd "$(dirname "$openrex")" && pwd)/$(basename "$openrex")
dir=$(mktemp -d /tmp/openrex-ssh.XXXXXX); chmod 700 "$dir"
a= b=
cleanup() { for pid in "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
command -v perl >/dev/null || { echo "compare-ssh: needs perl for the fake ssh's forward" >&2; exit 1; }

mkdir -p "$dir/bin"
cat >"$dir/bin/ssh" <<'EOF'
#!/bin/sh
# The fake ssh: log the run, then answer as the scenario says.
printf '%s\n' "$*" >>"$LOG"
n=$(wc -l <"$LOG" | tr -d ' ')
eval "c=\${CODE_$n-\${CODE:-0}} e=\${ERR_$n-\${ERRTXT:-}} o=\${OUT_$n-\${OUTTXT:-}} s=\${SLEEP_$n-\${SLEEP:-}} live=\${LIVE_$n:-}"
eval "ask=\${ASK_$n-\${ASK:-}}"
if [ -n "$ask" ]; then
  hint=${ASK_HINT:-}
  if [ -n "${REX_SSH_ASKPASS_SOCKET:-}" ]; then broker=broker; elif [ -n "${SSH_ASKPASS:-}" ]; then broker=external; else broker=none; fi
  printf 'askpass=%s require=%s\n' "$broker" "${SSH_ASKPASS_REQUIRE:-}" >>"$LOG.ask"
  if [ -n "${SSH_ASKPASS:-}" ]; then
    for question in $(seq 1 "${ASK_REPEAT:-1}"); do
      SSH_ASKPASS_PROMPT="$hint" "$SSH_ASKPASS" "$ask" >"$LOG.answer"; code=$?
      printf 'answer=[%s] code=%s\n' "$(cat "$LOG.answer")" "$code" >>"$LOG.ask"
    done
  fi
fi
[ -z "$e" ] || printf "$e" >&2
[ -z "$o" ] || printf "$o"
if [ -n "$live" ]; then
  case " $* " in
  *" -L "*)
    spec=$(printf '%s\n' "$*" | sed 's/.* -L \([^ ]*\) .*/\1/')
    exec perl "$FAKE_DIR/forward.pl" "${spec%%:*}" "${spec#*:}" ;;
  *dial-stdio*)
    sock=$(printf '%s\n' "$*" | sed -n 's/.* -S \([^ ]*\) __internal.*/\1/p')
    unset REX_SSH_ASKPASS_SOCKET SSH_ASKPASS SSH_ASKPASS_REQUIRE
    exec "$REMOTE" -S "${sock:-$SERVER_SOCK}" __internal dial-stdio --autostart=false ;;
  esac
fi
[ -z "$s" ] || sleep "$s"
exit "$c"
EOF
# forward.pl LOCAL REMOTE: what ssh -N -L LOCAL:REMOTE does for one host.
cat >"$dir/bin/forward.pl" <<'EOF'
use strict; use IO::Socket::UNIX; use IO::Select;
my ($local, $remote) = @ARGV;
unlink $local;
my $l = IO::Socket::UNIX->new(Local => $local, Listen => 16) or die "listen: $!";
$SIG{CHLD} = 'IGNORE';
while (my $c = $l->accept) {
  next if fork;
  my $r = IO::Socket::UNIX->new(Peer => $remote);
  if (!$r) {
    # The readiness probe connects and closes without sending a request.
    # Report a channel failure only for an actual forwarded connection.
    if (sysread($c, my $request, 65536)) {
      print STDERR "channel 0: open failed: connect failed: No such file or directory\n";
    }
    exit 0;
  }
  my $sel = IO::Select->new($c, $r);
  while (my @ready = $sel->can_read) {
    for my $h (@ready) {
      my $n = sysread($h, my $buf, 65536);
      exit 0 unless $n;
      syswrite($h == $c ? $r : $c, $buf);
    }
  }
}
EOF
chmod 755 "$dir/bin/ssh"
export FAKE_DIR="$dir/bin" HOME="$dir" SHELL=/bin/sh XDG_CONFIG_HOME="$dir/config" XDG_STATE_HOME="$dir/state"
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION REX_HOME OPENREX_TOKEN OPENREX_URL
unset CODE ERRTXT OUTTXT SLEEP
unset SSH_ASKPASS SSH_ASKPASS_REQUIRE REX_SSH_ASKPASS_SOCKET
probe=$(cd "$(dirname "$0")" && pwd)/sshprobe.py

# Each CLI's own server, which the live scenarios reach.
mkdir -p "$dir/srv"
"$rex" server run --listen "unix://$dir/srv/ref.sock" --restore=false --state-dir "$dir/ref-state" >"$dir/ref.log" 2>&1 & a=$!
"$openrex" server run --listen "unix://$dir/srv/ours.sock" --http-listen 127.0.0.1:0 --restore=false --state-dir "$dir/ours-state" >"$dir/ours.log" 2>&1 & b=$!
for i in $(seq 1 160); do
  [ -S "$dir/srv/ref.sock" ] && [ -S "$dir/srv/ours.sock" ] && break
  kill -0 "$a" && kill -0 "$b" || { echo "a server did not start" >&2; exit 1; }
  sleep .05
done

listener() { printf '{"listeners":[{"endpoint":"unix://%s","addresses":["%s"],"transport":"unix","primary":true}]}' "$1" "$1"; }
NP='{"listeners":[{"endpoint":"npipe:////./pipe/rex","transport":"named_pipe"}]}'
case_n=0 failed=0
# side BIN NAME SOCK: run one CLI through the fake ssh, printing its exit
# status, output and the remote commands it ran.
side() {
  c="$dir/c$case_n/$2"; mkdir -p "$c/r"; chmod 700 "$c" "$c/r"
  sock=$3
  if [ -n "${CACHE:-}" ]; then
    mkdir -p "$c/state/rex" "$c/config/openrex/state"
    printf '%s\n' "$CACHE" >"$c/state/rex/host-endpoints.json"
    printf '%s\n' "$CACHE" >"$c/config/openrex/state/host-endpoints.json"
    chmod 600 "$c/state/rex/host-endpoints.json" "$c/config/openrex/state/host-endpoints.json"
  fi
  for run in $(seq 1 "${REPEAT:-1}"); do
    set +e
    env HOME="$c" REX_RUNTIME_DIR="$c/r" XDG_RUNTIME_DIR="$c/r" XDG_STATE_HOME="$c/state" XDG_CONFIG_HOME="$c/config" XDG_CACHE_HOME="$c/cache" \
      LOG="$c/log" REMOTE="$1" SERVER_SOCK="$sock" \
      python3 "$probe" "$1" --color never --autostart=false --timeout "${TO:-5s}" -S ssh://user@h ls >"$c/out" 2>&1
    s=$?
    set -e
    printf '[%s]\n' "$s"
    cat "$c/out"
  done
  if [ "${SHOW_CACHE:-}" = 1 ]; then
    if [ "$2" = ref ]; then file="$c/state/rex/host-endpoints.json"; else file="$c/config/openrex/state/host-endpoints.json"; fi
    cat "$file"
    python3 -c 'import os,sys; print("mode=%03o" % (os.stat(sys.argv[1]).st_mode & 0o777))' "$file"
  fi
  # A dropped login is tried again after random pauses, so the number of
  # tries in a given time varies: repeats count once.
  if [ "${FULL_ARGS:-}" = 1 ]; then
    sed -E 's/ControlPath="[^"]+"/ControlPath="CONTROL"/g; s/-L [^: ]+:/-L LOCAL:/' "$c/log" | sed 's/^/> /'
  else
    [ -f "$c/log" ] && sed "s/^-N .*/(forward)/; s/.* -- ssh:\/\/user@h *//" "$c/log" | grep -v 'Library/Application Support' | uniq | sed 's/^/> /'
  fi
  [ ! -f "$c/log.ask" ] || cat "$c/log.ask"
  return 0
}
# Go's HTTP client puts "net/http: HTTP/1.x transport connection broken: "
# before why a request failed only if the request went out before the
# connection broke. A bridge that answers and exits at once races the
# request, so the prefix comes and goes with timing, for Rex too: in the
# "bridge garbage" scenario on a 2-CPU Linux VM, Rex printed it in 596 and
# left it out in 3 of 600 idle runs, and 446 and 123 of 600 runs under CPU
# load (the other 1 and 31 worded the race in other ways). It is dropped.
norm() { sed -E -e "s#$dir/c[0-9]+/(ref|ours)#DIR#g; s#$dir/srv/(ref|ours)\.sock#SOCK#g; s/openrex/rex/g; s/OpenRex/Rex/g" -e 's#(Get "[^"]*": )net/http: HTTP/1\.x transport connection broken: #\1#'; }
# check NAME [VAR=VALUE...]: one scenario. @SOCK@ in a value is the side's
# own server socket.
check() {
  case_n=$((case_n + 1)); name=$1; shift
  ref=$( (for kv in "$@"; do export "${kv%%=*}=$(printf '%s' "${kv#*=}" | sed "s#@SOCK@#$dir/srv/ref.sock#g")"; done; side "$rex" ref "$dir/srv/ref.sock") | norm)
  ours=$( (for kv in "$@"; do export "${kv%%=*}=$(printf '%s' "${kv#*=}" | sed "s#@SOCK@#$dir/srv/ours.sock#g")"; done; side "$openrex" ours "$dir/srv/ours.sock") | norm)
  if [ "$ref" = "$ours" ]; then
    echo "ok   $name"
  else
    failed=$((failed + 1))
    echo "FAIL $name"
    printf '%s\n' "$ref" >"$dir/ref.txt"; printf '%s\n' "$ours" >"$dir/ours.txt"
    diff -u "$dir/ref.txt" "$dir/ours.txt" | sed 's/^/     /' || :
  fi
}
J=$(listener /tmp/rs.sock)
LIVE='{"listeners":[{"endpoint":"unix://@SOCK@","addresses":["@SOCK@"],"transport":"unix","primary":true}]}'

# ssh fails (status 255): what it printed decides the message.
check "255, nothing printed" CODE=255
check "255, cannot resolve" CODE=255 'ERRTXT=ssh: Could not resolve hostname x: nope\n'
check "255, two lines" CODE=255 'ERRTXT=line one\nline two\n'
check "255, blank lines and spaces" CODE=255 'ERRTXT=\n\nfoo   \n\n  \n'
check "255, many lines" CODE=255 'ERRTXT=a\nb\nc\nd\ne\nf\ng\nh\ni\nj\nk\nl\nm\n'
check "255, control characters" CODE=255 'ERRTXT=one\t two\033[31m red\r\nlast\n'
check "255, long lines" CODE=255 "ERRTXT=$(printf 'x%.0s' $(seq 1 1500))\n$(printf 'y%.0s' $(seq 1 1500))\nend\n"
check "255, no trailing newline" CODE=255 'ERRTXT=first\nunfinished'
check "255, ssh warnings" CODE=255 'ERRTXT=Warning: Permanently added h (ED25519) to the list of known hosts.\nboom\n'
check "255, permission denied" CODE=255 'ERRTXT=debug\nuser@h: Permission denied (publickey).\n'
check "255, host key" CODE=255 'ERRTXT=@@@\nREMOTE HOST IDENTIFICATION HAS CHANGED!\nHost key verification failed.\n'
check "255, connection refused" CODE=255 'ERRTXT=ssh: connect to host h port 22: Connection refused\n'
check "255, login timed out" CODE=255 'ERRTXT=x\nConnection to h port 22 timed out\n'
check "255, banner timeout" CODE=255 'ERRTXT=Connection timed out during banner exchange\nConnection to h port 22 timed out\n'
check "255, proxy closed" CODE=255 'ERRTXT=kex_exchange_identification: read: Connection reset by peer\nConnection reset by UNKNOWN port 65535\n'
check "255, proxy said why" CODE=255 'ERRTXT=proxy: no route\nConnection closed by UNKNOWN port 65535\n'
check "255, forward refused" CODE=255 'ERRTXT=Could not request local forwarding.\n'
check "255, host drops the login" TO=1s CODE=255 'ERRTXT=Connection closed by 1.2.3.4 port 22\n'

# The remote shell does not find the program, or the program fails.
check "1, nothing printed" CODE=1
check "1, some output" CODE=1 'ERRTXT=boom\n'
check "127, command not found" CODE=127 'ERRTXT=sh: openrex: command not found\n'
check "127, then the per-user install" CODE_1=127 'OUT_2={}' CODE_3=255 'ERR_3=gone\n'
check "1, the program said no server" CODE=1 'ERRTXT=Error: remote said no\n'
check "4, several Error lines" CODE=4 'ERRTXT=x\nError: first\nError: second\nafter\n'
check "2, nothing printed" CODE=2
check "3, last line" CODE=3 'ERRTXT=a\nb\nc\n'
check "3, Go crash" CODE=3 'ERRTXT=goroutine\nfatal error: boom\npanic: x\n'
check "2, GODEBUG" CODE=2 'ERRTXT=fatal error: GODEBUG: bad value\n'
check "2, GODEBUG, then another failure" CODE_1=2 'ERR_1=fatal error: GODEBUG: bad value\n' CODE_2=2 'ERR_2=other\n'
check "2, GODEBUG, then works" CODE_1=2 'ERR_1=fatal error: GODEBUG: bad value\n' 'OUT_2={}' CODE_3=255

# The status answers, but not as a server status.
check "0, empty status" CODE=0
check "0, garbage status" 'OUTTXT=garbage'
check "0, truncated status" 'OUTTXT={"listeners":['

# The forward fails.
check "forward exits 0" "OUT_1=$J"
check "forward 255, nothing printed" "OUT_1=$J" CODE_2=255
check "forward 255, printed" "OUT_1=$J" CODE_2=255 'ERR_2=a\nboom\n'
check "forward 1" "OUT_1=$J" CODE_2=1 'ERR_2=x\n'
check "forward, permission denied" "OUT_1=$J" CODE_2=255 'ERR_2=Permission denied (publickey).\n'
check "forward, proxy closed" "OUT_1=$J" CODE_2=255 'ERR_2=kex_exchange_identification: read: Connection reset by peer\nConnection reset by UNKNOWN port 65535\n'

# No Unix socket to forward to, or a forward ssh refuses: the stdio bridge.
check "no socket, bridge 255" 'OUT_1={}' CODE_2=255 'ERR_2=boom\n'
check "no socket, bridge 255 silent" 'OUT_1={}' CODE_2=255
check "no socket, bridge not found" 'OUT_1={}' CODE_2=127 'ERR_2=x\n'
check "no socket, bridge 1" 'OUT_1={}' CODE_2=1 'ERR_2=a\nb\n'
check "no socket, bridge no server" 'OUT_1={}' CODE_2=1 'ERR_2=Error: no Rex server is running at /x, and autostart is disabled\n'
check "no socket, bridge 3" 'OUT_1={}' CODE_2=3 'ERR_2=a\nb\n'
check "no socket, bridge 3 silent" 'OUT_1={}' CODE_2=3
check "no socket, bridge auth" 'OUT_1={}' CODE_2=255 'ERR_2=Permission denied (publickey).\n'
check "no socket, bridge says nothing" 'OUT_1={}' CODE_2=0
check "no socket, bridge garbage" 'OUT_1={}' 'OUT_2={}'
check "no socket, bridge 404" 'OUT_1={}' 'OUT_2=HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n'
check "named pipe, bridge not found" "OUT_1=$NP" CODE_2=1 'ERR_2=x\n'
check "named pipe, bridge GODEBUG" "OUT_1=$NP" CODE_2=2 'ERR_2=fatal error: GODEBUG x\n'
check "forward refused, bridge not found" "OUT_1=$J" CODE_2=255 'ERR_2=Could not request local forwarding.\n' CODE_3=1 'ERR_3=x\n'
check "forward refused, bridge 255" "OUT_1=$J" CODE_2=255 'ERR_2=unix_listener: path too long\n' CODE_3=255 'ERR_3=zz\n'

# ssh still running when the time runs out.
check "status hangs, silent" TO=1s SLEEP_1=3
check "status hangs, printed" TO=1s SLEEP_1=3 'ERR_1=a\nb\n'
check "status hangs, login timed out" TO=1s SLEEP_1=3 'ERR_1=Connection to h port 22 timed out\n'
check "forward hangs, printed" TO=1s "OUT_1=$J" SLEEP_2=3 'ERR_2=hello\n'
check "bridge hangs, printed" TO=1s 'OUT_1={}' SLEEP_2=3 'ERR_2=hello\n'

# Working connections. What ssh prints on the way is not shown.
check "forward works" "OUT_1=$LIVE" 'ERR_1=Warning: Permanently added h.\n' LIVE_2=1 'ERR_2=banner\n'
check "bridge works" 'OUT_1={}' LIVE_2=1 'ERR_2=banner\n'
check "forward refused, bridge works" "OUT_1=$LIVE" CODE_2=255 'ERR_2=Could not request local forwarding.\n' LIVE_3=1

# A second process uses the saved socket without running status. Cache
# writes retain unrelated host history and do not rewrite newer versions.
check "cached socket, second invocation" "OUT_1=$J" REPEAT=2 CODE_3=255 SHOW_CACHE=1
check "cache preserves hosts" 'CACHE={"version":1,"hosts":{"host-id":"ssh://other"}}' "OUT_1=$J" SHOW_CACHE=1
check "cached socket, no discovery" 'CACHE={"version":1,"hosts":{},"ssh_sockets":{"ssh://user@h":"/tmp/rs.sock"}}' CODE_1=255 SHOW_CACHE=1
check "invalid cached socket" 'CACHE={"version":1,"hosts":{},"ssh_sockets":{"ssh://user@h":"relative"}}' "OUT_1=$J" SHOW_CACHE=1
check "newer cache is untouched" 'CACHE={"version":2,"hosts":{},"ssh_sockets":{"ssh://user@h":"/tmp/old.sock"}}' "OUT_1=$J" SHOW_CACHE=1
check "dead socket, server gone" "OUT_1=$J" LIVE_2=1 CODE_3=1 'ERR_3=Error: not running\n'
check "dead socket, malformed rediscovery" "OUT_1=$J" LIVE_2=1 OUT_3=x
check "cached socket relocated" 'CACHE={"version":1,"hosts":{},"ssh_sockets":{"ssh://user@h":"/tmp/rs.sock"}}' LIVE_1=1 "OUT_2=$LIVE" LIVE_3=1 SHOW_CACHE=1
check "dead socket, same server still starting" "OUT_1=$J" LIVE_2=1 "OUT_3=$J" TO=1s

# The helper is invoked by the fake ssh, never by a real network client.
check "terminal password" PTY_MODE=1 "ASK=user@h's password: " CODE=255 'ERRTXT=Permission denied (publickey).\n'
check "terminal key passphrase" PTY_MODE=1 "ASK=Enter passphrase for key '/tmp/key': " CODE=255 'ERRTXT=Permission denied (publickey).\n'
check "terminal host confirmation" PTY_MODE=1 'ASK=Are you sure (yes/no)? ' ANSWER=yes CODE=255 'ERRTXT=Host key verification failed.\n'
check "terminal explicit confirmation" PTY_MODE=1 'ASK=Trust?' ASK_HINT=confirm ANSWER=no CODE=255 'ERRTXT=Host key verification failed.\n'
check "terminal notification" PTY_MODE=1 ASK=Notice ASK_HINT=none CODE=255 'ERRTXT=Permission denied (publickey).\n'
check "external askpass" PTY_MODE=1 ASK=Password: SSH_ASKPASS=/usr/bin/false CODE=255 'ERRTXT=Permission denied (publickey).\n'
check "redirected external askpass" ASK=Password: SSH_ASKPASS=/usr/bin/false CODE=255 'ERRTXT=Permission denied (publickey).\n'
check "user answer does not consume timeout" PTY_MODE=1 'ASK=Password: ' ANSWER_DELAY=1.5 TO=1s CODE=255 'ERRTXT=Permission denied (publickey).\n'
check "terminal bridge works" PTY_MODE=1 FULL_ARGS=1 API_OUTPUT=1 TO=10s 'OUT_1={}' LIVE_2=1
check "terminal forward works" PTY_MODE=1 FULL_ARGS=1 API_OUTPUT=1 TO=10s "OUT_1=$LIVE" LIVE_2=1
check "terminal forward arguments" PTY_MODE=1 FULL_ARGS=1 "OUT_1=$J" CODE_2=255
check "terminal bridge arguments" PTY_MODE=1 FULL_ARGS=1 'OUT_1={}' CODE_2=255
check "password retried by same ssh" PTY_MODE=1 "ASK=user@h's password: " ASK_REPEAT=2 CODE=255 'ERRTXT=Permission denied (publickey).\n'
check "password shared with second ssh" PTY_MODE=1 "ASK=user@h's password: " "OUT_1=$J" CODE_2=255 'ERR_2=Permission denied (publickey).\n'
check "challenge not reused" PTY_MODE=1 'ASK=Verification code: ' "OUT_1=$J" CODE_2=255 'ERR_2=Permission denied (publickey).\n'
check "question interrupted" PTY_MODE=1 'ASK=Password: ' ANSWER_SIGNAL=interrupt CODE=255 'ERRTXT=Permission denied (publickey).\n'
check "question gets EOF" PTY_MODE=1 'ASK=Password: ' ANSWER_SIGNAL=eof CODE=255 'ERRTXT=Permission denied (publickey).\n'

long=$(python3 -c 'print("x"*70000,end="")')
check "status overlong stderr token" CODE=255 "ERRTXT=kept\n$long\nlast\n"
check "status overlong unfinished token" CODE=255 "ERRTXT=kept\n$long"
check "forward overlong stderr token" "OUT_1=$J" CODE_2=255 "ERR_2=kept\n$long\nlast\n"
check "bridge overlong stderr token" 'OUT_1={}' CODE_2=255 "ERR_2=kept\n$long\nlast\n"

# Hidden command help is generated with the same global flags.
"$rex" __internal dial-stdio -h | norm >"$dir/ref.help"
"$openrex" __internal dial-stdio -h | norm >"$dir/ours.help"
if ! diff -u "$dir/ref.help" "$dir/ours.help"; then failed=$((failed+1)); fi
"$rex" __internal askpass -h | norm >"$dir/ref.help"
"$openrex" __internal askpass -h | norm >"$dir/ours.help"
if ! diff -u "$dir/ref.help" "$dir/ours.help"; then failed=$((failed+1)); fi

if [ "$failed" -ne 0 ]; then
  echo "$failed of $case_n scenarios differ" >&2
  exit 1
fi
echo "all $case_n scenarios match"
