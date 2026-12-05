#!/bin/sh
# Compare where restored panes start between the reference Rex server and
# OpenRex: the stock CLI drives each server, panes move to other directories,
# the server restarts with its saved sessions, and each restored pane reports
# its directory. Rex starts a restored pane where its process last was.
# A server killed with SIGKILL restores from what it saved periodically:
# panes that moved and then had output while it ran.
# Panes whose program exited and stayed open come back too: Rex restores a
# terminal from its options without the command (so login, shell and env
# stay), runs it again, and keeps or closes it by the same exit rules.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
rex=$(cd "$(dirname "$rex")" && pwd)/$(basename "$rex"); openrex=$(cd "$(dirname "$openrex")" && pwd)/$(basename "$openrex")
dir=$(mktemp -d /tmp/openrex-restore.XXXXXX); chmod 700 "$dir"; dir=$(cd "$dir" && pwd -P)
pids=
cleanup() { for pid in $pids; do kill "$pid" 2>/dev/null || :; done; for pid in $pids; do wait "$pid" 2>/dev/null || :; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_TOKEN OPENREX_URL
export SHELL=/bin/sh
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"

serve() {
  rm -f "$D/sock"
  if [ "$run" = ref ]; then
    HOME="$D/home" XDG_RUNTIME_DIR="$D/run" "$rex" server run --listen "unix://$D/sock" --state-dir "$D/state" >>"$D/server.log" 2>&1 & server_pid=$!
  else
    HOME="$D/home" XDG_RUNTIME_DIR="$D/run" "$openrex" server run --listen "unix://$D/sock" --http-listen 127.0.0.1:0 --state-dir "$D/state" >>"$D/server.log" 2>&1 & server_pid=$!
  fi
  pids="$pids $server_pid"
  for i in $(seq 1 200); do [ -S "$D/sock" ] && break; sleep .05; done
  [ -S "$D/sock" ] || { cat "$D/server.log" >&2; exit 1; }
}
r() { HOME="$D/home" "$rex" --autostart=false --timeout 5s -S "unix://$D/sock" "$@"; }
# report has each pane of session $1 write its directory, and prints it.
report() {
  rm -f "$D/out"
  r send -s "$1" "pwd -P >$D/out" >/dev/null; r send-key -s "$1" enter >/dev/null
  for i in $(seq 1 100); do [ -s "$D/out" ] && break; sleep .05; done
  printf '%s %s\n' "$1" "$(sed "s#$D#D#" "$D/out" 2>/dev/null || echo none)"
}
# mk creates session $1 whose terminal has the creator options $2.
mk() {
  r api call session.create "{\"label\":\"$1\",\"initial_windows\":[{\"layout\":{\"block\":{\"flavor\":\"com.superlogical.terminal.shell\",\"options\":$2}}}]}" >/dev/null
}
# exited prints, for each session with an exited or restarted program, its
# last exit, the program running now and what the terminal shows.
exited_sessions="Kept Waits KeepShell False Direct"
exited() {
  for s in $exited_sessions; do
    printf '%s ' "$s"
    r block call -s "$s" process 2>&1 | jq -c '[.last_exit, .child.name]' 2>/dev/null || :
    r capture -s "$s" 2>&1 | grep -v '^ *$' | sed -e 's/^Last login:.*/LAST LOGIN/' -e "s#$D#D#g" | sed 's/^/  /'
  done
}
exercise() {
  D=$dir/$run; mkdir -p "$D/home/start" "$D/moved" "$D/killed" "$D/run"; chmod 700 "$D/run"
  serve
  r new Home >/dev/null
  r new Start -c "$D/home/start" >/dev/null
  r new Moved >/dev/null; r send -s Moved "cd $D/moved" >/dev/null; r send-key -s Moved enter >/dev/null
  r new Gone -c "$D/home/start" >/dev/null
  mk Kept '{"shell":"none","command":["/bin/sh","-c","echo kept-output; exit 3"],"login":false,"exit":{"on_completion":false}}'
  mk Waits '{"shell":"none","command":["/bin/sh","-c","echo quick-output; exit 4"]}'
  mk KeepShell '{"exit":{"on_completion":false}}'
  mk False '{"shell":"/usr/bin/false"}'
  mk Direct '{"shell":"/bin/bash","command":["/bin/sleep","100"],"login":false,"env":{"RESTORED":"yes"}}'
  sleep 2
  r send -s KeepShell 'echo shell-said-bye; exit 7' >/dev/null; r send-key -s KeepShell enter >/dev/null
  sleep 4
  echo "## before the restart"; for s in Home Start Moved Gone; do report "$s"; done
  exited
  kill -TERM "$server_pid"; wait "$server_pid" 2>/dev/null || :
  rmdir "$D/home/start" 2>/dev/null || :; mkdir -p "$D/home/start"
  serve; sleep 1
  echo "## restored"; for s in Home Start Moved Gone; do report "$s"; done
  sleep 1; exited
  r send -s Direct 'echo "$0 RESTORED=$RESTORED"' >/dev/null; r send-key -s Direct enter >/dev/null
  # The restored shells exit: Kept stays open as created, Waits closes.
  for s in Kept Waits; do r send -s "$s" 'sleep 0.5; exit 9' >/dev/null; r send-key -s "$s" enter >/dev/null; done
  sleep 2
  echo "## restored programs exited"; exited
  r ls | sed 's/[0-9a-f]\{6\}$/ID/'
  r send -s Moved "cd $D/killed" >/dev/null; r send-key -s Moved enter >/dev/null
  sleep 3
  kill -KILL "$server_pid"; wait "$server_pid" 2>/dev/null || :
  sleep 1; serve; sleep 1
  echo "## restored after SIGKILL"; for s in Home Start Moved Gone; do report "$s"; done
  sleep 1; exited
  kill -TERM "$server_pid"; wait "$server_pid" 2>/dev/null || :
}
for run in ref openrex; do exercise >"$dir/$run.txt" 2>&1; done
if diff -u "$dir/ref.txt" "$dir/openrex.txt"; then
  echo "Restored panes started where Rex starts them, for $(grep -c '^[A-Z]' "$dir/ref.txt") reports."
else
  echo "Restore differs from Rex (diff above: - reference, + openrex)." >&2; exit 1
fi
