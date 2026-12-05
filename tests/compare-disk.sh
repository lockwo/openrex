#!/bin/sh
# Compare what the reference Rex and OpenRex leave on disk: each program's
# server and CLI run the same scenario (a server started with and without
# --state-dir and --restore, sessions with terminals, an SSH agent the
# server was given and one rex forward ssh-agent forwards, windows moved
# between sessions, sessions killed, files dropped on a terminal and
# copied both ways, hosts and home commands, server stop, and a server
# killed with SIGKILL and started again), and after each step every file,
# directory, link and socket under the run's HOME, XDG and runtime
# directories and the --state-dir is listed with its type, mode, link
# target and content. IDs, process IDs, times and the run's directory are
# normalized, and each session and block is named by when it was made.
# The CLI's state directory is rex in XDG_STATE_HOME for Rex and state in
# OpenRex's configuration directory, and both list as STATEROOT. A third
# run drives the OpenRex server with the stock CLI.
#
# Each program saves sessions in its own format, which is not compared:
# what the servers keep in servers/ of the state directory (Rex's
# snapshot.db and block state, OpenRex's layout.json), and OpenRex's
# access token for its HTTP listener.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
rex=$(cd "$(dirname "$rex")" && pwd)/$(basename "$rex"); openrex=$(cd "$(dirname "$openrex")" && pwd)/$(basename "$openrex")
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d /tmp/openrex-disk.XXXXXX); chmod 700 "$dir"; dir=$(cd "$dir" && pwd -P)
pids=
cleanup() {
  for pid in $pids; do kill "$pid" 2>/dev/null || :; done
  for pid in $pids; do wait "$pid" 2>/dev/null || :; done
  # What a shell started in the background without reporting it as $!.
  pkill -f "$dir/" 2>/dev/null || :
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION REX_HOME REX_RUNTIME_DIR OPENREX_TOKEN OPENREX_URL SSH_AUTH_SOCK \
  XDG_RUNTIME_DIR XDG_STATE_HOME XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME
export SHELL=/bin/sh
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$here/isolate-shell.sh"; isolate_shell "$dir"
(cd "$here/.." && go build -o "$dir/rexapp" ./tests/rexapp)
app="$dir/rexapp"
host=$(hostname)

# The run's directories. The server listens on the default socket, so that
# the CLI's home is this server.
setup() {
  D=$dir/$run; mkdir -p "$D/home" "$D/run" "$D/work" "$D/agents"; chmod 700 "$D" "$D/run"
  sock=$D/run/rex/server.sock
  "$app" -echo "$D/agents/server.sock" >/dev/null 2>&1 & pids="$pids $!"
  "$app" -echo "$D/agents/forwarded.sock" >/dev/null 2>&1 & pids="$pids $!"
  for s in server forwarded; do for i in $(seq 1 100); do [ -S "$D/agents/$s.sock" ] && break; sleep .05; done; done
  printf 'local\n' >"$D/work/local.txt"; chmod 640 "$D/work/local.txt"
  : >"$D/names.sed"; seen=; tokens=; killed=; serve_agent=$D/agents/server.sock
}
xdgvars() {
  echo HOME="$D/home" XDG_RUNTIME_DIR="$D/run" XDG_STATE_HOME="$D/xstate" XDG_CONFIG_HOME="$D/xconfig" \
    XDG_DATA_HOME="$D/xdata" XDG_CACHE_HOME="$D/xcache"
}
xdg() { env $(xdgvars) "$@"; }
# serve starts the run's server with the agent serve_agent names, if any.
serve() {
  rm -f "$sock"
  if [ "$run" = ref ]; then
    (cd "$D/work" && exec env $(xdgvars) ${serve_agent:+SSH_AUTH_SOCK="$serve_agent"} "$rex" server run --listen "unix://$sock" "$@") >>"$D/server.log" 2>&1 &
  else
    (cd "$D/work" && exec env $(xdgvars) ${serve_agent:+SSH_AUTH_SOCK="$serve_agent"} "$openrex" server run --listen "unix://$sock" --http-listen 127.0.0.1:0 "$@") >>"$D/server.log" 2>&1 &
  fi
  pids="$pids $!"
  for i in $(seq 1 200); do [ -S "$sock" ] && break; sleep .05; done
  [ -S "$sock" ] || { cat "$D/server.log" >&2; exit 1; }
  # The server's own process ID, from its runtime record: a shell that
  # starts background jobs some other way may not report it as $!.
  server_pid=
  for i in $(seq 1 200); do
    server_pid=$(cat "$D"/run/rex/servers/*/runtime.json 2>/dev/null | jq -r .pid 2>/dev/null || :)
    [ -n "$server_pid" ] && [ "$server_pid" != "$killed" ] && break; sleep .05
  done
  [ -n "$server_pid" ] && [ "$server_pid" != "$killed" ] || { echo "no runtime record" >&2; exit 1; }
  pids="$pids $server_pid"
  settle
}
# gone waits for the server to exit and finish removing what it removes.
gone() {
  for i in $(seq 1 200); do kill -0 "$server_pid" 2>/dev/null || break; sleep .05; done
  for i in $(seq 1 100); do [ -z "$(ls "$D"/run/rex/servers/*/runtime.json 2>/dev/null)" ] && break; sleep .05; done
  settle
}
settle() { sleep .5; }
# c runs the run's CLI from its working directory: Rex's for the reference
# and the stock run, OpenRex's for the openrex run.
c() {
  if [ "$run" = openrex ]; then cli=$openrex; else cli=$rex; fi
  st=0; (cd "$D/work" && xdg "$cli" --autostart=false --timeout 5s "$@") </dev/null >"$D/out" 2>&1 || st=$?
  echo "\$ $* -> $st" | norm
}
# q asks the server with the stock CLI, which keeps its own state apart.
q() { env HOME="$dir/scratch" XDG_STATE_HOME="$dir/scratch" "$rex" --autostart=false --timeout 5s -S "unix://$sock" "$@"; }
# names gives each session and block a name by when it was first seen.
names() {
  for sid in $(q api call session.list | jq -r '.sessions[].session_id'); do
    name "$sid" S
    for b in $(q block ls -s "$sid" -q --short=false 2>/dev/null || :); do name "$b" B; done
  done
}
name() {
  id=$(echo "$1" | sed 's/.*://; s/-//g' | tail -c 13)
  case " $seen " in *" $id "*) return ;; esac
  seen="$seen $id"; n=$(echo "$seen" | wc -w | tr -d ' ')
  echo "s/$id/$2$n/g" >>"$D/names.sed"
}
# snap lists the run's files after step $1. A server's directories are
# named by the order the servers started.
snap() {
  echo "## $1"
  for t in $(find "$D" -name '[0-9]*-[0-9a-f]*' | grep -oE '/[0-9]+-[0-9a-f]{16}$' | sort -u | tr -d /); do
    case " $tokens " in *" $t "*) ;; *) tokens="$tokens $t"; echo "s/$t/SERVER$(echo "$tokens" | wc -w | tr -d ' ')/g" >>"$D/names.sed" ;; esac
  done
  perl -MFile::Find -MDigest::MD5 -e '
    my $root = shift; my @out;
    find({ no_chdir => 1, wanted => sub {
      my @s = lstat($_); my $rel = substr($_, length($root) + 1);
      return if $rel eq "";
      if ($rel =~ m{^(agents|server\.log|names\.sed|out|fwd\.out)(/|$)}) { $File::Find::prune = 1 if -d _; return }
      my $what;
      if (-l _) { $what = "link " . readlink($_) }
      elsif (-d _) { $what = "dir" }
      elsif (-S _) { $what = "socket" }
      elsif (-p _) { $what = "fifo" }
      elsif (-f _) {
        open(my $f, "<", $_) or die; binmode $f; local $/; my $c = <$f> // "";
        if (length($c) <= 400 && $c !~ /[\x00-\x08\x0e-\x1f]/) { $c =~ s/\n/\\n/g; $what = "file \"$c\"" }
        else { $what = "file " . length($c) . " bytes" }
      } else { $what = "other" }
      push @out, sprintf("%s %04o %s", $rel, $s[2] & 07777, $what);
    }}, $root);
    print "$_\n" for sort @out;' "$D" | norm | sort
}
# The stock run has both programs' state directories: the CLI's and the
# server's default one.
norm() {
  sed -E -f "$D/names.sed" | sed -E \
    -e "s#$D#D#g; s#^(xstate/rex|xconfig/openrex/state)#STATEROOT#; s#D/(xstate/rex|xconfig/openrex/state)#D/STATEROOT#g" \
    -e 's#run/rex/agent/[0-9a-f]{8}#run/rex/agent/AGENTS#g; s/[0-9a-f]{64}/HASH/g' \
    -e 's/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/UUID/g' \
    -e 's/"pid":[0-9]+/"pid":N/; s/"start_id":"[^"]*"/"start_id":T/; s/"(updated_at|seen)":"[^"]*"/"\1":T/g' \
    -e "s/\"added_from\":\"$host\"/\"added_from\":HOST/g" \
    -e '/^(xstate|xconfig|xconfig\/openrex|xconfig\/openrex\/token) /d' \
    -e '/^(STATEROOT|state)\/servers( |\/)/d' | grep -v '^$' | sort -u
}

exercise() {
  setup
  serve --state-dir "$D/state"
  snap "server started with --state-dir"
  c new A --shell=none -- /bin/cat; c new B --shell=none -- /bin/cat; c run -s A --shell=none -- /bin/cat; names
  snap "two sessions, three terminals"
  if [ "$run" = openrex ]; then cli=$openrex; else cli=$rex; fi
  (cd "$D/work" && exec env $(xdgvars) "$cli" --autostart=false forward ssh-agent -s A --agent "$D/agents/forwarded.sock") >"$D/fwd.out" 2>&1 &
  pids="$pids $!"
  for i in $(seq 1 100); do [ -n "$(q forward ls -s A -q 2>/dev/null)" ] && break; sleep .05; done
  settle; snap "agent forwarded to A"
  # The forward is found by its command line, which names this run.
  pkill -TERM -f "forward ssh-agent -s A --agent $D/agents/forwarded.sock" || :
  for i in $(seq 1 200); do pgrep -f "forward ssh-agent -s A --agent $D/agents/forwarded.sock" >/dev/null || break; sleep .05; done; settle
  snap "forward stopped"
  c window move -s A --to B; settle; names
  snap "A's active window moved to B"
  c new C --shell=none -- /bin/cat; names; c kill C; settle
  snap "C made and killed"
  "$app" -socket "$sock" -upload "one.txt=hello,two.txt=" >/dev/null 2>&1 || :
  c cp local.txt :copied.txt; c cp :copied.txt ./back.txt; settle
  snap "files dropped on a terminal and copied both ways"
  c home; c hosts; c hosts add far 127.0.0.1:1; c home set "unix://$sock"; c home unset; settle
  snap "hosts and home commands"
  c server stop; gone
  snap "server stopped"
  serve --state-dir "$D/state"; names
  snap "restarted, restoring"
  # A killed server leaves its runtime record, naming it, behind.
  kill -KILL "$server_pid"; killed=$server_pid; wait "$killed" 2>/dev/null || :
  for i in $(seq 1 200); do kill -0 "$killed" 2>/dev/null || break; sleep .05; done; settle
  snap "killed with SIGKILL"
  serve --state-dir "$D/state"; names
  snap "started after SIGKILL"
  c server stop; gone
  serve --restore=false
  c new D --shell=none -- /bin/cat; names
  snap "default state directory, --restore=false"
  c server stop; gone
  serve_agent=
  serve --restore=false
  c new E --shell=none -- /bin/cat; names
  snap "a server given no agent"
  c server stop; gone
  snap "every server stopped"
}

for run in ref stock openrex; do exercise >"$dir/$run.txt" 2>&1; done
status=0
for run in stock openrex; do
  if ! diff -u "$dir/ref.txt" "$dir/$run.txt"; then
    echo "Files on disk differ from Rex's for $run (diff above: - reference, + $run)." >&2; status=1
  fi
done
[ "$status" = 0 ] && echo "OpenRex left the same files as Rex after $(grep -c '^## ' "$dir/ref.txt") steps, with the stock CLI and its own."
exit "$status"
