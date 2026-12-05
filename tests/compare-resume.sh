#!/bin/sh
# Compare Program Resume between the reference Rex server and OpenRex, through
# the stock CLI: what config check says about the trust rules in init.lua,
# the records a terminal keeps for OSC 7577 reports and for detected
# programs, program_resume_changed events, the server log, and what a
# server restart starts in each terminal (shell, argv, cwd, environment),
# including a restart after a crash ten minutes after a resume.
#
# The programs that report are tests/resumefake under the names of real
# programs, on a PATH the terminals' shells take from startup files in a
# private ZDOTDIR (tests/isolate-shell.sh). Nothing real is ever started:
# the script stops if a terminal would find a program anywhere else.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
rex=$(cd "$(dirname "$rex")" && pwd)/$(basename "$rex"); openrex=$(cd "$(dirname "$openrex")" && pwd)/$(basename "$openrex")
dir=$(mktemp -d /tmp/openrex-resume.XXXXXX); chmod 700 "$dir"; dir=$(cd "$dir" && pwd -P)
pids=
cleanup() { for pid in $pids; do kill "$pid" 2>/dev/null || :; done; for pid in $pids; do wait "$pid" 2>/dev/null || :; done; pkill -f "$dir/" 2>/dev/null || :; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_TOKEN OPENREX_URL OSC7577_TOKEN REX_CONFIG ENV
export SHELL=/bin/sh
. "$(dirname "$0")/isolate-shell.sh"
(cd "$(dirname "$0")/.." && go build -o "$dir/fake" ./tests/resumefake)
UUID=015d3962-6f9e-45c3-92bc-c7cef5068215

serve() {
  rm -f "$D/sock"
  if [ "$run" = ref ]; then set -- "$rex" server run; else set -- "$openrex" server run --http-listen 127.0.0.1:0; fi
  "$@" --listen "unix://$D/sock" --state-dir "$D/state" >>"$D/server.log" 2>&1 & server_pid=$!
  pids="$pids $server_pid"
  for i in $(seq 1 200); do [ -S "$D/sock" ] && break; sleep .05; done
  [ -S "$D/sock" ] || { cat "$D/server.log" >&2; exit 1; }
}
stop() { kill -TERM "$server_pid"; wait "$server_pid" 2>/dev/null || :; }
r() { "$rex" --autostart=false --timeout 5s -S "unix://$D/sock" "$@"; }
new() { r new "$1" -c "${2:-$D/home}" >/dev/null; }
blk() { r api call -s "$1" session.view | jq -er '.windows[0].focused_block_id'; }
say() { r send -s "$1" "$2" >/dev/null; r send-key -s "$1" enter >/dev/null; }
norm() { sed -E "s#$D#D#g; s/\"pid\":[0-9]+/\"pid\":PID/g; s/pid=[0-9]+/pid=PID/g; s/\"reported_at\":\"[^\"]*\"/\"reported_at\":T/g"; }
recs() { printf '%s ' "$1"; r block call -b "$(blk "$1")" program_resume_records | norm; }
config() { printf '%s\n' "$@" >"$D/config/rex/init.lua"; }
# logs prints the server log's resume lines since the last call, sorted, as
# terminals restore at once.
logs() {
  tail -n +$((${logged:-0} + 1)) "$D/server.log" | grep -E 'program resume record|terminal: (not )?resuming' |
    sed -E 's/^[0-9\/]+ [0-9:]+ //; s/ command="[a-z]+ server run"//' | norm | sort || :
  logged=$(wc -l <"$D/server.log")
}
started() { sort "$D/fake.log" 2>/dev/null | norm; : >"$D/fake.log"; }
proc() { printf '%s ' "$1"; r block call -b "$(blk "$1")" process | jq -c '{f:.foreground|{argv0,name,cwd}, a:[.ancestors[]?|.name]}' | norm; }
# check has both config check outputs, text and JSON, for an init.lua.
check() {
  printf '%s\n' "$@" >"$D/config/rex/init.lua"
  echo "### $*"
  "$bin" config check 2>&1 | sed -n '/^settings:/,$p' | norm || :
  "$bin" config check --json 2>/dev/null | jq -cS '{settings,removed_settings,settings_incomplete,resume_rules,resume_rules_omitted,diagnostics}' | norm || :
}

exercise() {
  D=$dir/$run; logged=0
  mkdir -p "$D/home/code" "$D/home/work" "$D/home/gone" "$D/config/rex" "$D/xdg-state" "$D/run" "$D/bin"
  chmod 700 "$D/run"
  export HOME="$D/home" XDG_CONFIG_HOME="$D/config" XDG_STATE_HOME="$D/xdg-state" XDG_RUNTIME_DIR="$D/run" REX_RUNTIME_DIR="$D/run" FAKE_LOG="$D/fake.log"
  # Copies, not links: a process's executable name is its file's. They
  # replace the helper's stubs of the same names. Each copy runs once here:
  # macOS checks a new executable on its first launch, and that check takes
  # about 40 ms longer under a locally built OpenRex than under the signed
  # Rex, enough to push a program's own report past the 100 ms foreground
  # check. Both servers detect at the same moment once launches are warm.
  for n in claude pi nvim lazygit htop ssh node; do
    cp "$dir/fake" "$D/bin/$n"
    FAKE_LOG=/dev/null OSC7577_TOKEN= "$D/bin/$n" </dev/null >/dev/null 2>&1 || :
  done
  isolate_shell "$D"
  bin=$rex; [ "$run" = ref ] || bin=$openrex

  echo "## config check"
  check ''
  check 'rex.set("resume.defaults", false)'
  check 'rex.set("resume.defaults", "no")' 'rex.set("resume.trust.codex", false)'
  check 'rex.set("resume.trust.codex", false)' 'rex.set("resume.trust.claude.dir", { "~/code", "/srv/work" })' 'rex.set("resume.trust.claude.flags.--dangerously-skip-permissions", false)' 'rex.set("resume.trust.nvim", { command = { "nvim", "-S", rex.match.under("~/.local/state/nvim/sessions") } })'
  check 'rex.set("resume.trust.claude.flags.--model", "kep")' 'rex.set("resume.trust.claude.flags.--x", "refuse")' 'rex.set("resume.trust.claude.flags.--model", "drop")' 'rex.set("resume.trust.claude.flags.--newflag", { "keep", values = 1 })' 'rex.set("resume.trust.claude.env.FOO", "keep")' 'rex.set("resume.trust.claude.env.CLAUDE_CONFIG_DIR", false)'
  check 'rex.set("resume.trust.claude.flags.--dangerously-skip-permissions", "keeep")' 'rex.set("resume.trust.crush.except", false)' 'rex.set("resume.trust.vibe.detect", true)'
  check 'rex.set("resume.trust.claude", { dir = "~/code" })' 'rex.set("resume.trust.copilot.flags", { ["--model"] = { "keep", values = 1 } })' 'rex.set("resume.trust.gemini.flags", {})'
  check 'rex.set("resume.trust.claude", false)' 'rex.set("resume.trust.claude.dir", "~/code")' 'rex.set("resume.trust.lazygit.dir", "~/code")' 'rex.set("resume.trust.codex", false)' 'rex.set("resume.trust.codex", { command = { "codex", "resume", rex.match.uuid } })'
  check 'rex.set("resume.defaults", false)' 'rex.set("resume.trust.pi.dir", "~/x")' 'rex.set("resume.trust.claude", { command = { "claude", "--resume", rex.match.uuid }, flags = { ["--model"] = { "keep", values = 1 }, ["--continue"] = "drop" } })' 'rex.set("resume.trust.claude.dir", "/srv")'
  check 'rex.set("resume.trust.cursor", { command = { { "agent", "cursor-agent" }, "--resume", rex.match.uuid } })' 'rex.set("resume.trust.amp", { command = { "amp", "threads", "continue", rex.match.uuid { prefix = "T-" } } })' 'rex.set("resume.trust.x", { command = { "x", rex.match.id, rex.match.name }, env = { FOO = "keep" } })' 'rex.set("resume.trust.y", { command = { "y" }, flags = { ["--m"] = { action = "keep", values = "many" }, ["--o"] = { "drop", values = "optional" }, ["-v"] = "refuse", ["-q"] = false } })'
  check 'rex.set("resume.trust.ssh", { command = { "ssh", rex.match.any }, flags = { ["-A"] = "keep", ["-p"] = { "keep", values = 1 } }, detect = true })' 'rex.set("resume.trust.htop", { command = { "htop" }, detect = true })' 'rex.set("resume.trust.dev", { command = { "npm run dev" }, run = { "npm", "run", "dev" }, dir = "~/code", detect = true })' 'rex.set("resume.trust", { lazygit = { command = { "lazygit" } }, codex = false })'
  check 'rex.set("resume.trust.a", { command = { "a", rex.match.any } })' 'rex.set("resume.trust.b", { command = { "b" }, run = { "b" } })' 'rex.set("resume.trust.c", { command = { "c" }, except = { "run" } })' 'rex.set("resume.trust.d", { command = { "d" }, except = { "-run" }, flags = {} })' 'rex.set("resume.trust.e", { cmd = { "e" } })' 'rex.set("resume.trust.f", { command = { "f" }, flags = { ["--m"] = { "keep", value = 1 } } })'
  check 'rex.set("resume.trust.g", { command = { "g" }, flags = { ["--m"] = { "keep", values = "1" } } })' 'rex.set("resume.trust.h", { command = { "h" }, flags = { ["--m"] = { "keep", values = 0 } } })' 'rex.set("resume.trust.my.tool", { command = { "t" } })' 'rex.set("resume.trust.i", { command = { "i", rex.match.uuid("T-") } })' 'rex.set("resume.trust.j", { command = { "~/bin/j" } })' 'rex.set("resume.trust.k", { command = { "./k" } })' 'rex.set("resume.trust.l", { command = {} })'
  check 'rex.set("resume.trust.m", { command = { "m", rex.match.under("rel") } })' 'rex.set("resume.trust.n", { command = { "n" }, dir = { "~/a", 3 } })' 'rex.set("resume.trust.o", "x")' 'rex.set("resume.trust", false)' 'rex.set("resume.zzz", 1)' 'rex.set("resume.trust.claude.zzz", 1)' 'rex.set("resume.defaults")'
  check 'rex.set("resume.trust.lazygit", { command = { "lazygit" } })' 'error("stop")'

  # Records for reports and detected programs.
  rules() {
    config 'rex.set("resume.trust.lazygit", { command = { "lazygit" }, dir = "~/code" })' \
      'rex.set("resume.trust.htop", { command = { "htop" }, detect = true })' \
      'rex.set("resume.trust.ssh", { command = { "ssh", rex.match.any }, flags = { ["-A"] = "keep", ["-v"] = "drop", ["-p"] = { "keep", values = 1 } }, detect = true })' \
      'rex.set("resume.trust.nvim", { command = { "nvim", "-S", rex.match.under("~/s") } })' "$@"
  }
  rules
  serve
  echo "## records"
  set -- \
    a "FAKE_REPORT='claude|--resume|$UUID|--model|opus' claude --model opus -c 'fix the tests'" \
    b "FAKE_REPORT='claude|--resume|$UUID' claude --print hi" \
    c "FAKE_REPORT='claude|--resume|nope' claude" \
    d "FAKE_REPORT='claude|--resume|$UUID' claude --frobnicate" \
    e "FAKE_REPORT='pi|--session|$UUID' pi --model x" \
    f "FAKE_REPORT='nvim|-S|$D/home/s.vim' nvim" \
    g "FAKE_REPORT='claude|--resume|$UUID' pi" \
    h "FAKE_PID=%p FAKE_REPORT='claude|--resume|$UUID' claude" \
    i "/usr/bin/time env FAKE_REPORT='claude|--resume|$UUID' claude" \
    j "FAKE_REPORT='claude|--resume|$UUID|--model|opus|--dangerously-skip-permissions' claude --dangerously-skip-permissions --model opus" \
    k "FAKE_REPORT='claude|--resume|$UUID' node $D/bin/claude" \
    l "FAKE_REPORT='claude|--resume|$UUID|--model' claude" \
    m "FAKE_REPORT='claude|--resume|$UUID|--model|x' claude --model=opus mcp" \
    n "FAKE_CWD=$D/home/gone FAKE_REPORT='claude|--resume|$UUID' claude" \
    o "FAKE_REPORT='claude|--resume|$UUID|extra' claude --model=opus" \
    p "FAKE_REPORT='$D/bin/claude|--resume|$UUID' claude" \
    q "FAKE_REPORT='lazygit' lazygit" \
    s "FAKE_CWD=$D/home/code FAKE_REPORT='lazygit' lazygit" \
    t "htop" u "htop -d 10" v "ssh -p 2200 -v -A devbox" w "ssh devbox ls" \
    x "FAKE_REPORT='claude|--resume|$UUID' ssh devbox" \
    y "CLAUDE_CONFIG_DIR=$D/home/cc FAKE_REPORT='claude|--resume|$UUID' claude"
  labels=
  while [ $# -gt 0 ]; do
    cwd=$D/home; [ "$1" = s ] && cwd=$D/home/work; [ "$1" = q ] && cwd=$D/home/work
    new "$1" "$cwd"; say "$1" "$2"; labels="$labels $1"; shift 2
  done
  sleep 2
  for s in $labels; do recs "$s"; done
  echo "## protocol"
  R="pid=%P:time=%T:argv=Y2xhdWRl,LS1yZXN1bWU=,MDE1ZDM5NjItNmY5ZS00NWMzLTkyYmMtYzdjZWY1MDY4MjE1"
  set -- \
    ok "FAKE_RAW='$R' claude" \
    badmac "FAKE_BADMAC=1 FAKE_RAW='$R' claude" \
    old "FAKE_TIME_OFFSET=-100 FAKE_RAW='$R' claude" \
    future "FAKE_TIME_OFFSET=100 FAKE_RAW='$R' claude" \
    within "FAKE_TIME_OFFSET=-50 FAKE_RAW='$R' claude" \
    bel "FAKE_BEL=1 FAKE_RAW='$R' claude" \
    relative "FAKE_RAW='$R#pid=%P:time=%T:argv=Li9ydW4uc2g=' claude" \
    both "FAKE_RAW='$R#pid=%P:time=%T:argv=bnZpbQ==:clear=1' claude" \
    need "FAKE_RAW='$R#pid=%P:time=%T:argv=bnZpbQ==:need=later' claude" \
    needknown "FAKE_RAW='pid=%P:time=%T:argv=Y2xhdWRl:need=cwd,argv' claude" \
    unknownkey "FAKE_RAW='pid=%P:time=%T:zzz=1:argv=Y2xhdWRl' claude" \
    relcwd "FAKE_RAW='$R#pid=%P:time=%T:argv=bnZpbQ==:cwd=cHJvamVjdA==' claude" \
    dupkey "FAKE_RAW='$R#pid=%P:time=%T:time=%T:argv=bnZpbQ==' claude" \
    emptyfirst "FAKE_RAW='$R#pid=%P:time=%T:argv=,eA==' claude" \
    emptylater "FAKE_RAW='pid=%P:time=%T:argv=Y2xhdWRl,,eA==' claude" \
    nopad "FAKE_RAW='pid=%P:time=%T:argv=bnZpbQ' claude" \
    badpad "FAKE_RAW='$R#pid=%P:time=%T:argv=bnZpbQ=' claude" \
    control "FAKE_RAW='$R#pid=%P:time=%T:argv=bnZpbQo=' claude" \
    dash "FAKE_RAW='$R#pid=%P:time=%T:argv=LXg=' claude" \
    upper "FAKE_RAW='$R#pid=%P:time=%T:ARGV=bnZpbQ==' claude" \
    otherpid "FAKE_RAW='pid=1:time=%T:argv=Y2xhdWRl' claude" \
    bigpid "FAKE_RAW='pid=99999999999999999999:time=%T:argv=Y2xhdWRl' claude" \
    question "FAKE_RAW='?' claude"
  labels=
  while [ $# -gt 0 ]; do new "$1"; say "$1" "$2"; labels="$labels $1"; shift 2; done
  # A report near the length limit, from a file: a typed line that long is cut.
  for n in 1800 2100; do
    printf 'export FAKE_RAW="pid=%%P:time=%%T:argv=bnZpbQ==,%s"; exec nvim\n' "$(i=0; while [ $i -lt $(( (n - 40) / 4 )) ]; do printf YWFh; i=$((i + 1)); done)" >"$D/long$n.sh"
    new "long$n"; say "long$n" "sh $D/long$n.sh"; labels="$labels long$n"
  done
  sleep 1.5
  for s in $labels; do recs "$s" | sed -E 's/"(YWFh|aaa)[a-zA-Z]*"/"LONG"/g'; done
  echo "## events"
  new ev; r events -s ev --json >"$D/events" 2>/dev/null & ev=$!; pids="$pids $ev"; sleep .4
  say ev "FAKE_REPORT='claude|--resume|$UUID' claude"; sleep .6
  say ev report; sleep .4; say ev clear; sleep .4; say ev report; sleep .4
  rules 'rex.set("resume.trust.claude", false)'; r config reload >/dev/null; sleep .4
  rules; r config reload >/dev/null; sleep .4
  say ev quit; sleep .4
  say ev "FAKE_RAW='$R#pid=%P:time=%T:argv=Li9ydW4uc2g=' claude"; sleep .6
  # htop starts after the records of the programs that quit above are gone
  # (2 seconds after their exit), not at the edge of that grace.
  say ev quit; sleep 2.6; say ev htop; sleep .8; say ev quit; sleep 2.6
  kill "$ev" 2>/dev/null || :; wait "$ev" 2>/dev/null || :
  jq -c 'select(.payload.event.payload.name == "program_resume_changed") | .payload.event.payload.payload | {reason, records: [.records[] | [.program, .owner.name, .trusted, .untrusted_reason, .rule, .chosen, .source]]}' "$D/events"
  stop
  echo "## log"; logs

  # What a restart starts.
  rm -rf "$D/state"; : >"$D/fake.log"; mkdir -p "$D/home/s"
  rules
  serve
  set -- \
    S1 "FAKE_REPORT='claude|--resume|$UUID|--model|opus' claude --model opus --verbose" \
    S2 "FAKE_REPORT='nvim|-S|$D/home/s/\$(touch $D/home/pwned) a;b.vim' nvim" \
    S3 "FAKE_REPORT='pi|--session|$UUID' pi" \
    S4 "FAKE_CWD=$D/home/gone FAKE_REPORT='claude|--resume|$UUID' claude" \
    S5 "FAKE_REPORT='lazygit' lazygit" \
    S6 "FAKE_CWD=$D/home/code FAKE_REPORT='lazygit' lazygit" \
    S7 "CLAUDE_CONFIG_DIR=$D/home/cc FAKE_REPORT='claude|--resume|$UUID|\$(reboot)' claude" \
    S8 "htop" \
    S9 "FAKE_REPORT='claude|--resume|$UUID' claude"
  labels=
  while [ $# -gt 0 ]; do
    cwd=$D/home; [ "$1" = S5 ] && cwd=$D/home/code; [ "$1" = S6 ] && cwd=$D/home/work
    new "$1" "$cwd"; say "$1" "$2"; labels="$labels $1"; shift 2
  done
  sleep 1.5
  # S9's program exits on its own, so its record goes before the restart.
  say S9 quit; sleep 2.6
  stop
  rmdir "$D/home/gone"
  rules 'rex.set("resume.trust.pi", false)'
  : >"$D/fake.log"; echo "## restart"; logs >/dev/null
  serve; sleep 2.5
  started
  for s in $labels; do proc "$s"; done
  for s in S1 S5 S8; do recs "$s"; done
  say S7 quit; sleep .3; say S7 "echo \"cc=\${CLAUDE_CONFIG_DIR-unset}\" >$D/cc"; sleep .5; cat "$D/cc" | norm
  [ ! -e "$D/home/pwned" ] || { echo "a resumed argument ran as shell code" >&2; exit 1; }
  stop
  logs
  echo "## restart again"; serve; sleep 2.5; started; stop; logs
  echo "## restart after a crash"
  rm -rf "$D/state"; config ''
  serve; new K; say K "FAKE_REPORT='claude|--resume|$UUID' claude"; new L; say L "FAKE_REPORT='pi|--session|$UUID' pi"; sleep 1.5; stop
  serve; sleep 1.2; started; kill -KILL "$server_pid"; wait "$server_pid" 2>/dev/null || :; pkill -f "$D/bin/" || :
  serve; sleep 2; started; stop; logs
  echo "## restart with a broken init.lua"
  rm -rf "$D/state"
  serve; new K; say K "FAKE_REPORT='claude|--resume|$UUID' claude"; sleep 1.5; stop
  config 'error("stop")'; serve; sleep 2; started; stop
  config ''; serve; sleep 2; started; stop; logs
  # A terminal whose shell is nushell, by the block's shell option: the
  # restart resumes its program as nushell's first job.
  echo "## nushell"
  if [ -z "$nu" ]; then echo "skipped: no nushell"; return; fi
  rm -rf "$D/state"; mkdir -p "$D/home/cc"
  serve; new N
  nub() { r api call -s N session.new_block "{\"flavor\":\"com.superlogical.terminal.shell\",\"label\":\"$1\",\"options\":{\"shell\":\"$nu\"}}" | jq -er .block_id; }
  N1=$(nub plain); N2=$(nub env)
  for b in $N1 $N2; do for i in $(seq 1 100); do r capture -b "$b" --trim | grep -q 'home>' && break; sleep .1; done; done
  r send -b "$N1" "FAKE_REPORT='claude|--resume|$UUID' claude" >/dev/null; r send-key -b "$N1" enter >/dev/null
  r send -b "$N2" "CLAUDE_CONFIG_DIR=$D/home/cc FAKE_REPORT='claude|--resume|$UUID' claude" >/dev/null; r send-key -b "$N2" enter >/dev/null
  sleep 1.5
  for b in $N1 $N2; do r block call -b "$b" program_resume_records | norm; done
  stop; : >"$D/fake.log"; serve; sleep 3; started
  for b in $N1 $N2; do r block call -b "$b" process | jq -c '{f:.foreground|{argv0,name,cwd}, a:[.ancestors[]?|.name]}' | norm; done
  stop; logs
}

# A crash long after a resume. Ten minutes after a server starts, its
# snapshot of every block saves each terminal's record anew: a record that a
# restart resumed, and that nothing reported again, is gone, so the next
# restart neither says it was already tried nor starts it again. Both servers
# run this at once, next to the rest of the comparison.
later() {
  D=$dir/$run-later; logged=0
  mkdir -p "$D/home" "$D/config/rex" "$D/xdg-state" "$D/run" "$D/bin"
  chmod 700 "$D/run"
  export HOME="$D/home" XDG_CONFIG_HOME="$D/config" XDG_STATE_HOME="$D/xdg-state" XDG_RUNTIME_DIR="$D/run" REX_RUNTIME_DIR="$D/run" FAKE_LOG="$D/fake.log"
  for n in claude pi; do cp "$dir/fake" "$D/bin/$n"; done
  isolate_shell "$D"
  config ''
  echo "## restart after a crash ten minutes after a resume"
  serve; new K; say K "FAKE_REPORT='claude|--resume|$UUID' claude"; new L; say L "FAKE_REPORT='pi|--session|$UUID' pi"; sleep 1.5; stop
  serve; sleep 615; started; kill -KILL "$server_pid"; wait "$server_pid" 2>/dev/null || :; pkill -f "$D/bin/" || :
  serve; sleep 2; started; stop; logs
}
nu=$(test_nu "$dir/nushell" || :)
[ -n "$nu" ] || echo "compare-resume: no nushell (set OPENREX_TEST_NU, or allow the download of nushell $nu_version); skipping its case" >&2
for run in ref openrex; do (later) >"$dir/$run-later.txt" 2>&1 & later_pids="${later_pids:-} $!"; done
for run in ref openrex; do (exercise) >"$dir/$run.txt" 2>&1 || { cat "$dir/$run.txt" >&2; exit 1; }; done
for pid in $later_pids; do wait "$pid" || { cat "$dir/ref-later.txt" "$dir/openrex-later.txt" >&2; exit 1; }; done
cat "$dir/ref-later.txt" >>"$dir/ref.txt"; cat "$dir/openrex-later.txt" >>"$dir/openrex.txt"
if diff -u "$dir/ref.txt" "$dir/openrex.txt"; then
  echo "Program Resume matched Rex: $(grep -c '^### ' "$dir/ref.txt") config checks, $(grep -c '^[a-zA-Z0-9]* {"records"' "$dir/ref.txt") record lists, the events, server log and restarts."
else
  echo "Program Resume differs from Rex (diff above: - reference, + openrex)." >&2; exit 1
fi
