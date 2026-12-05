#!/bin/sh
# Compare rex cp, rex forward, rex open, rex block stream and a terminal's
# download_begin between the
# reference Rex server and OpenRex: the stock CLI against Rex, the stock CLI
# against OpenRex, and openrex against OpenRex. Each run has its own server,
# home directory and working directory, set up identically. The script
# records every command's stdout, stderr and exit status, the file trees on
# both sides with modes, times, link targets and contents, the bytes that
# come back through forwards, and the requests a scripted app client gets.
# Forwards only listen on and connect to loopback addresses and sockets in
# the temporary directory. A forward also rides out a dropped connection,
# through a proxy that cuts its connections, and a server restart.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
rex=$(cd "$(dirname "$rex")" && pwd)/$(basename "$rex"); openrex=$(cd "$(dirname "$openrex")" && pwd)/$(basename "$openrex")
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d /tmp/openrex-transfer.XXXXXX); chmod 700 "$dir"
pids=
cleanup() {
  for pid in $pids; do kill "$pid" 2>/dev/null || :; done
  for pid in $pids; do wait "$pid" 2>/dev/null || :; done
  chmod -R u+rwx "$dir" 2>/dev/null || :; rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_TOKEN OPENREX_URL BROWSER SSH_AUTH_SOCK
export SHELL=/bin/sh
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
(cd "$here/.." && go build -o "$dir/rexapp" ./tests/rexapp)
app="$dir/rexapp"
host=$(hostname | cut -d. -f1)

# A tree with files, an empty directory, links inside and out, and fixed
# modes and times.
fixture() {
  mkdir -p "$1/tree/sub/deep" "$1/tree/empty"
  printf 'hello\n' >"$1/tree/a.txt"; printf world >"$1/tree/sub/b.txt"; printf '' >"$1/tree/sub/deep/zero"
  head -c 70000 /dev/zero | tr '\0' x >"$1/tree/big.dat"
  ln -s a.txt "$1/tree/link"; ln -s ../../../outside "$1/tree/sub/escape"
  chmod 640 "$1/tree/a.txt"; chmod 600 "$1/tree/sub/b.txt"; chmod 750 "$1/tree/sub"; chmod 700 "$1/tree/empty"
  find "$1/tree" -depth -exec touch -h -t 202501020304.05 {} +
}
# One line per entry: mode, time, and the link target or the size and a
# digest of the content. Links get the time they were made. A directory's time shows only while it is empty:
# entries arriving in it set it to when they arrived.
tree() {
  [ -e "$1" ] || [ -L "$1" ] || { echo "(no $2)"; return; }
  perl -MFile::Find -MDigest::MD5 -e '
    my $root = shift; my @out;
    find({ no_chdir => 1, wanted => sub {
      my @s = lstat($_); my $rel = substr($_, length($root)) || "."; my $what;
      if (-l _) { $what = "link " . readlink($_) }
      elsif (-d _) { $what = "dir" }
      elsif (-f _) { open(my $f, "<", $_) or die; binmode $f; $what = "file " . $s[7] . " " . Digest::MD5->new->addfile($f)->hexdigest }
      else { $what = "other" }
      my $time = (-l _) ? "-" : $s[9];
      if (-d _) { opendir(my $d, $_) or die; my @e = grep { !/^\.\.?$/ } readdir($d); $time = "-" if @e }
      push @out, sprintf("%s %04o %s %s", $rel, $s[2] & 07777, $time, $what);
    }}, $root);
    print "$_\n" for sort @out;' "$1" | sed "s#^#$2 #"
}

start() {
  D=$dir/$run; mkdir -p "$D/home" "$D/local" "$D/run"; chmod 700 "$D" "$D/run"
  fixture "$D/home"; fixture "$D/local"; mkdir -p "$D/outside" "$D/local/up/inner"
  printf x >"$D/local/up/f1"; printf yy >"$D/local/up/inner/f2"; chmod 600 "$D/local/up/f1"
  find "$D/local/up" -depth -exec touch -h -t 202402030405.06 {} +
  mkdir -p "$D/home/locked"; printf s >"$D/home/locked/secret"; chmod 000 "$D/home/locked/secret"
  mkfifo "$D/home/fifo"; ln -s ../outside "$D/home/trap"; touch -t 202402030405.06 "$D/outside"
  mkdir -p "$D/local/trap"; printf t >"$D/local/trap/planted"
  pxurl=-none-; port=; serve
}
# serve starts the run's server, restoring what an earlier server of the
# run saved.
serve() {
  rm -f "$D/sock"; : >"$D/server.log"
  if [ "$run" = ref ]; then
    HOME="$D/home" XDG_RUNTIME_DIR="$D/run" "$rex" server run --listen "unix://$D/sock" --state-dir "$D/state" >"$D/server.log" 2>&1 & server_pid=$!
  else
    HOME="$D/home" XDG_RUNTIME_DIR="$D/run" "$openrex" server run --listen "unix://$D/sock" --http-listen "${port:-127.0.0.1:0}" --state-dir "$D/state" >"$D/server.log" 2>&1 & server_pid=$!
  fi
  pids="$pids $server_pid"
  url=
  for i in $(seq 1 200); do
    url=$(awk '/ OpenRex web client /{for(i=1;i<=NF;i++)if($i~/^url=/){print substr($i,5);exit}}' "$D/server.log")
    [ -S "$D/sock" ] && { [ "$run" = ref ] || [ -n "$url" ]; } && break; sleep .05
  done
  [ -S "$D/sock" ] || { cat "$D/server.log" >&2; exit 1; }
  port=${url#http://}
}
# s sets up through the stock CLI; c runs the CLI under test from the run's
# working directory, with the server's home as its own.
s() { (cd "$D/local" && HOME="$D/home" "$rex" --autostart=false --timeout 5s -S "unix://$D/sock" "$@" </dev/null >/dev/null); }
c() {
  (cd "$D/local"; export HOME="$D/home"
  if [ "$run" = openrex ]; then export OPENREX_URL="$url"; exec "$openrex" "$@"; fi
  exec "$rex" --autostart=false --timeout 5s -S "unix://$D/sock" "$@")
}
# IDs, ports, times and this machine's name differ by construction, and
# OpenRex names itself where Rex says rex.
norm() {
  sed -E -e "s#$pxurl#PROXY#g; s#$D#D#g; s#$url#SERVER#g; s#unix://D/sock#SERVER#g; s#unix://D/px.sock#PROXY#g" \
    -e 's/(session|window|block|client|layer):[0-9a-f-]{36}/\1:ID/g' \
    -e 's/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/UUID/g' \
    -e 's/(^|[^0-9A-Za-z])[0-9a-f]{6}([^0-9A-Za-z]|$)/\1SHORT\2/g' \
    -e 's#/rex/agent/[0-9a-f]{8}/([tf])-[0-9a-f]{12}#/rex/agent/DIR/\1-ID#g' \
    -e 's/conn:[A-Z2-7]{26}/conn:REF/g; s/control-[0-9]+/control-N/g; s/127\.0\.0\.1:[0-9]+/127.0.0.1:PORT/g; s/localhost:[0-9]+/localhost:PORT/g; s/0\.0\.0\.0:[0-9]+/0.0.0.0:PORT/g' \
    -e 's#^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9:]{8} #TIME #' \
    -e "s/$host/HOST/g; s/OpenRex/Rex/g; s/openrex/rex/g" -e 's/   +/  /g'
}
t() {
  st=0
  c "$@" </dev/null >"$D/out" 2>"$D/err" || st=$?
  printf '$ %s\n' "$*" | norm
  for f in out err; do printf -- '-- %s\n' "$f"; norm <"$D/$f"; done
  printf -- '-- exit %s\n' "$st"
}
# bg starts a long-running command; stop ends it with SIGTERM, which a
# background job of a script cannot ignore, and records how it ended.
bg() {
  name=$1; shift
  (cd "$D/local"; export HOME="$D/home"
  if [ "$run" = openrex ]; then export OPENREX_URL="${via_url:-$url}"; exec "$openrex" "$@"; fi
  exec "$rex" --autostart=false --timeout 5s -S "unix://${via_sock:-$D/sock}" "$@") </dev/null >"$D/$name.out" 2>"$D/$name.err" &
  eval "${name}_pid=\$!"
}
# proxy puts a proxy that can drop every connection between later bg
# commands and the server.
proxy() {
  if [ "$run" = openrex ]; then
    "$app" -proxy 127.0.0.1:0 -to "$port" >"$D/px.addr" & proxy_pid=$!; await px.addr 127 1
    pxurl="http://$(cat "$D/px.addr")"; via_url=$pxurl
  else
    "$app" -proxy "$D/px.sock" -to "$D/sock" >"$D/px.addr" & proxy_pid=$!; await px.addr px.sock 1
    via_sock=$D/px.sock
  fi
  pids="$pids $proxy_pid"
}
# Retries while the server is away log how long each wait was, which varies.
settled() { grep -v 'could not reconnect' "$D/$1.err" >"$D/$1.tmp"; mv "$D/$1.tmp" "$D/$1.err"; }
await() { for i in $(seq 1 200); do [ "$(grep -c "$2" "$D/$1" 2>/dev/null || :)" -ge "$3" ] && return; sleep .05; done; echo "timed out waiting for $2 in $1" >&2; return 1; }
stop() {
  eval "pid=\$${1}_pid"; kill -TERM "$pid" 2>/dev/null || :; st=0; wait "$pid" || st=$?
  printf -- '-- %s stdout\n' "$1"; norm <"$D/$1.out"; printf -- '-- %s stderr\n' "$1"; norm <"$D/$1.err" | sort; printf -- '-- %s exit %s\n' "$1" "$st"
}
listen() { sed -n "s/.*INFO  forwarding listen=\\([^ ]*\\).*$2.*/\\1/p" "$D/$1.err" | head -1; }

copies() {
  echo "## cp: server to here"
  t cp -r :tree .; tree "$D/local/tree" local
  rm -rf "$D/local/tree"; fixture "$D/local"
  t cp :tree/a.txt ./copy.txt; tree "$D/local/copy.txt" copy
  t cp ':tree/*.txt' ':tree/sub/b.txt' ./; tree "$D/local/b.txt" b
  t cp -r :tree/sub ./tree; tree "$D/local/tree" merged
  t cp :nope .; t cp :tree .; t cp ':*.zzz' .; t cp :locked/secret .; t cp :fifo .
  t cp :tree/a.txt :x; t cp a b; t cp; t cp x; t cp : .; t cp -r :tree ./copy.txt
  t cp :tree/a.txt ./nodir/x; t cp :tree/a.txt ./copy.txt/; t cp :tree/a.txt :tree/link ./single
  t cp -r ':tree/s*' ./single; t cp :tree/a.txt :tree/a.txt .; t cp -s Nope :tree/a.txt .
  t cp --progress :tree/a.txt ./p.txt; t cp --progress -r :tree/sub ./psub; tree "$D/local/psub" psub
  t cp ':~/tree/link' ./followed; tree "$D/local/followed" followed
  echo "## cp: here to the server"
  t cp -r up :; tree "$D/home/up" up
  t cp up :; t cp up/f1 :tree/; t cp up/f1 :missing/; t cp -r up :tree/a.txt; t cp up/f1 up/inner/f2 :tree/a.txt
  t cp nonexist :; t cp '' :; t cp --progress up/f1 :pf1; t cp -r up :renamed; t cp up/f1 ':~/tilde.txt'
  t cp up/f1 :a up/f1 :b; t cp :a up/f1 .; t cp tree/link :; t cp -r tree :uploaded
  tree "$D/home/renamed" renamed; tree "$D/home/uploaded" uploaded; tree "$D/home/tilde.txt" tilde; tree "$D/home/tree/f1" into
  echo "## cp never writes through a link on the server"
  t cp -r trap :; tree "$D/outside" outside; tree "$D/home/trap" trap
  t block ls -A
  echo "## cp with no session given while several are available"
  s new Second --shell=none -- /bin/cat
  t cp up/f1 :second.txt; t cp :second.txt ./second.txt; tree "$D/home/second.txt" second-up; tree "$D/local/second.txt" second-down
  t cp -s Nope up/f1 :nope.txt; t block ls -A
  s kill Second
}

forwards() {
  echo "## forward"
  "$app" -echo 127.0.0.1:0 >"$D/echo.addr" & pids="$pids $!"; "$app" -echo "$D/echo.sock" >/dev/null & pids="$pids $!"
  await echo.addr 127 1; ea=$(cat "$D/echo.addr")
  t forward new; t forward new -L 80; t forward new -L x:y; t forward new -L 99999:a:1; t forward new -L 0:a:99999
  t forward new -R 0:/a:b; t forward new -L 0:a:1 extra; t forward new -L 0:a:1 -s Nope; t forward ls extra
  t forward close; t forward close --all --orphaned; t forward close nope; t forward open; t forward share
  t forward open -p 99999 80; t forward open --url-only notablock; t forward share ftp://x; t forward ssh-agent extra
  t fwd ls; t forward ls --json
  bg fwd forward new -v -L "127.0.0.1:0:$ea" -R "127.0.0.1:0:$ea" -L "$D/l.sock:$D/echo.sock" -R "$D/r.sock:$ea"
  await fwd.err 'INFO  forwarding' 4
  for spec in "to=$ea via" "on=.* to=$ea" "to=$D/echo.sock" "listen=$D/r.sock"; do
    "$app" -dial "$(listen fwd "$spec")" -send "through $spec" | norm
  done
  t forward ls; t forward ls --json; t forward ls -q; t forward ls -A --short=false
  ls -l "$D/r.sock" | cut -c1-10
  t forward close "$(c forward ls -q | head -1)"; await fwd.err 'was closed' 1; t forward ls
  stop fwd; t forward ls; t block ls -A
  [ -e "$D/r.sock" ] && echo "socket left behind" || echo "socket removed"
  bg one forward open --url-only "$ea"; await one.out http 1
  "$app" -dial "$(sed -n 's#http://##p' "$D/one.out")" -send "opened" | norm; stop one
  bg share forward share "$ea"; await share.out localhost 1
  "$app" -dial "$(cat "$D/share.out")" -send "shared" | norm; stop share
  bg url forward share "http://$ea/app?x=1"; await url.out http 1; stop url
  echo "## forward ssh-agent"
  "$app" -echo "$D/agent.sock" >"$D/agent.addr" & pids="$pids $!"
  await agent.addr . 1
  t forward ssh-agent
  bg agent forward ssh-agent -s Work --agent "$D/agent.sock"
  for i in $(seq 1 100); do [ -n "$(c forward ls -s Work -q)" ] && break; sleep .05; done
  # A listed tunnel need not yet have its terminal's agent links ready.
  # Wait for the socket through those links, not a successful data exchange:
  # once it exists, a failed relay must fail the test.
  s run -s Work --wait --shell=none -- /bin/sh -c "for i in \$(seq 1 100); do [ -S \"\$SSH_AUTH_SOCK\" ] && break; sleep .05; done; [ -S \"\$SSH_AUTH_SOCK\" ] || { echo 'agent socket never became ready' >&2; exit 1; }; \"$app\" -dial \"\$SSH_AUTH_SOCK\" -send through-agent >\"$D/agent.reply\" || exit 1; case \"\$SSH_AUTH_SOCK\" in */t-*) echo own >>\"$D/agent.reply\";; esac"
  norm <"$D/agent.reply"; t forward ls -s Work
  stop agent; t forward ls -s Work
  # Once the forward is gone, Linux Rex refuses the session's agent socket,
  # so the dial may fail: its reply, whatever it is, is compared.
  s run -s Work --wait --shell=none -- /bin/sh -c "\"$app\" -dial \"\$SSH_AUTH_SOCK\" -send after >\"$D/agent.reply\" || :"
  norm <"$D/agent.reply"
  echo "## a forward set up again takes over what a killed run left"
  bg killed forward new -v -R "$D/again.sock:$ea"; await killed.err 'INFO  forwarding' 1
  eval kill -KILL "\$killed_pid"; wait "$killed_pid" 2>/dev/null || :
  bg again forward new -v -R "$D/again.sock:$ea"; await again.err 'took over\|INFO  forwarding' 1; sleep .3
  "$app" -dial "$D/again.sock" -send "again" | norm; t forward ls -s Work; stop again; t forward ls -s Work
  s new Tmp --shell=none -- /bin/cat
  bg gone forward new -v -s Tmp -L "0:$ea"; await gone.err 'INFO  forwarding' 1; s kill Tmp; st=0; wait "$gone_pid" || st=$?
  printf -- '-- gone exit %s\n' "$st"; norm <"$D/gone.err"
}

reconnects() {
  echo "## a forward rides out a dropped connection with the same blocks"
  "$app" -echo 127.0.0.1:0 >"$D/echo2.addr" & pids="$pids $!"; await echo2.addr 127 1; ea=$(cat "$D/echo2.addr")
  s new Away --shell=none -- /bin/cat
  proxy
  bg away forward new -v -s Away -L "127.0.0.1:0:$ea" -R "$D/away.sock:$ea" -R "127.0.0.1:0:$ea"; await away.err 'INFO  forwarding' 3
  t forward ls -s Away --short=false
  kill -USR1 "$proxy_pid"; await away.err 'INFO  reconnected' 1
  for to in "$(listen away "to=$ea via")" "$D/away.sock"; do "$app" -dial "$to" -send "after a drop" | norm; done
  t forward ls -s Away --short=false
  echo "## and a server restart, taking its restored blocks back"
  kill -TERM "$server_pid"; wait "$server_pid" 2>/dev/null || :; serve
  await away.err 'reconnected as a new client' 1; await away.err 'took back the block' 3
  for to in "$(listen away "to=$ea via")" "$D/away.sock"; do "$app" -dial "$to" -send "after a restart" | norm; done
  t forward ls -s Away --short=false; t ls
  settled away; stop away; t forward ls -s Away; t forward ls -A
  via_url=; via_sock=
}

opens() {
  echo "## open"
  printf 'report\n' >"$D/local/report.txt"
  t open https://example.com/x; t open; t open nonexist-file; t open a:b; t open 1http:x
  "$app" -socket "$D/sock" -label scripted >"$D/app.out" 2>&1 & pids="$pids $!"; await app.out ready 1
  t open https://example.com/x; t -v open 'https://example.com/y?q=1' mailto:a@b; t open report.txt
  t -C scripted -v open https://example.com/z; t -C nope open https://example.com/z; t open report.txt nonexist-file
  "$app" -socket "$D/sock" -label refuser -refuse >"$D/refuse.out" 2>&1 & pids="$pids $!"; await refuse.out ready 1
  t -C refuser open https://example.com/no; t open https://example.com/ambiguous
  echo "-- requests the app received"; grep -v ready "$D/app.out" | norm; grep -v ready "$D/refuse.out" | norm
  echo "## a terminal's download_begin, as an app opens a file link"
  for f in tree/a.txt '~/tree/sub/b.txt' "$D/home/tree/big.dat" nope tree "$D/home/fifo" locked/secret tree/link; do
    printf -- '-- download %s\n' "$f" | norm; "$app" -socket "$D/sock" -download "$f" | norm | cut -c1-200
  done
  echo "## block stream"
  t block stream; t block stream shell; t block stream shell terminal extra; t block stream -s x
}

exercise() {
  start
  s new Work --shell=none -- /bin/cat
  copies; forwards; opens; reconnects
}
for run in ref stock openrex; do exercise >"$dir/$run.txt" 2>&1; done
status=0
for run in stock openrex; do
  if ! diff -u "$dir/ref.txt" "$dir/$run.txt"; then
    echo "Transfers differ from Rex for $run (diff above: - reference, + $run)." >&2; status=1
  fi
done
[ "$status" = 0 ] && echo "Transfers matched Rex across $(grep -c '^\$ ' "$dir/ref.txt") commands for the stock CLI and openrex: output, exit status, file trees, forwarded bytes and open requests."
exit "$status"
