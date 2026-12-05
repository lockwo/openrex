#!/bin/sh
# Compare the terminfo commands and the terminal type of panes between the
# reference Rex CLI and OpenRex. Each side runs the same scenarios in a home
# of its own, with a stand-in ssh on PATH that answers -V and -G the way
# OpenSSH does, follows one level of Include, honours the guard's TERM test
# and its "Match host !..." list, and logs how it was called. Transcripts are
# compared after the temporary directory becomes D and Rex's command name
# becomes openrex's. Then the compiled entry each side installs is compared
# with infocmp, and programs in a pane of each server report their TERM,
# tput colors and infocmp.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
abs() { (cd "$(dirname "$1")" && printf '%s/%s\n' "$(pwd)" "$(basename "$1")"); }
rex=$(abs "$rex"); openrex=$(abs "$openrex")
dir=$(mktemp -d /tmp/openrex-terminfo.XXXXXX)
a= b=
cleanup() { for pid in "$a" "$b"; do if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; done; rm -rf "$dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
unset REX_SERVER REX_CLIENT REX_BLOCK REX_WINDOW REX_SESSION OPENREX_TOKEN OPENREX_URL REX_TERM TERMINFO TERMINFO_DIRS TERM_PROGRAM \
  OPENREX_BLOCK_ID OPENREX_WINDOW_ID OPENREX_SESSION_ID
export SHELL=/bin/sh
# Terminals start the account's login shell: keep it, and what it finds
# on PATH, inside the test.
. "$(dirname "$0")/isolate-shell.sh"; isolate_shell "$dir"
syspath=$PATH

mkdir -p "$dir/fakessh" "$dir/nossh"
cat >"$dir/fakessh/ssh" <<'EOF'
#!/bin/sh
log=${FAKESSH_LOG:-/dev/null}
printf 'ssh' >>"$log"; for a in "$@"; do printf ' [%s]' "$a" >>"$log"; done; printf ' TERM=%s\n' "${TERM-}" >>"$log"
case "$1" in -V) echo "${FAKESSH_VERSION:-OpenSSH_9.9p2, LibreSSL 3.3.6}" >&2; exit 0 ;; esac
cfg=$HOME/.ssh/config g=0 prev=
for a in "$@"; do [ "$prev" = -F ] && cfg=$a; [ "$a" = -G ] && g=1; prev=$a; done
if [ $g = 1 ]; then
  [ -n "${FAKESSH_GFAIL:-}" ] && { echo "ssh: bad config line" >&2; exit 255; }
  for a; do last=$a; done
  echo "host $last"; echo "hostname ${FAKESSH_HOSTNAME:-$last}"; echo "user nobody"
  [ -n "${FAKESSH_SETENV:-}" ] && echo "setenv $FAKESSH_SETENV"
  files=$cfg
  [ -f "$cfg" ] && files="$cfg $(sed -n 's/^Include "\(.*\)"$/\1/p' "$cfg")"
  lc=$(printf %s "$last" | tr 'A-Z' 'a-z')
  for f in $files; do
    [ -f "$f" ] || continue
    grep -q '^ *SetEnv TERM=' "$f" || continue
    neg=$(sed -n 's/^Match host \([^ ]*\) .*/\1/p' "$f" | tr ',' '\n' | sed -n 's/^!//p' | tr 'A-Z' 'a-z')
    printf '%s\n' $neg | grep -qxF "$lc" && continue
    if ! grep -q 'xxterm-rex' "$f" || [ "x$TERM" = xxterm-rex ]; then
      echo "setenv $(sed -n 's/^ *SetEnv //p' "$f" | head -1)"; break
    fi
  done
  exit 0
fi
cat >/dev/null
[ -n "${FAKESSH_OUT:-}" ] && printf '%s\n' "$FAKESSH_OUT"
[ -n "${FAKESSH_ERR:-}" ] && printf '%s\n' "$FAKESSH_ERR" >&2
exit "${FAKESSH_EXIT:-255}"
EOF
chmod +x "$dir/fakessh/ssh"

# transcript BIN SIDE: every scenario, normalized, on stdout.
transcript() {
  bin=$1 side=$2
  n() { sed -e "s|$h|D|g" -e "s|${TMPDIR:-/tmp}/*rex-guard-[0-9]*\.conf|TMPGUARD|g" -e 's|/private/var/folders/[^]]*rex-guard-[0-9]*\.conf|TMPGUARD|g' -e 's|/var/folders/[^]]*rex-guard-[0-9]*\.conf|TMPGUARD|g'; }
  fresh() { h=$dir/$side.$1; rm -rf "$h"; mkdir -p "$h"; echo "### $1"; }
  t() {
    echo "\$ $*"
    set +e; (cd "$h" && env HOME="$h" XDG_CONFIG_HOME="$h/config" XDG_STATE_HOME="$h/state" XDG_DATA_HOME="$h/data" XDG_RUNTIME_DIR="$h/run" \
      PATH="$dir/fakessh:$syspath" FAKESSH_LOG="$h.log" $envs "$bin" "$@") >"$dir/o" 2>"$dir/e"; rc=$?; set -e
    n <"$dir/o"; n <"$dir/e" | sed 's/^/2> /'; echo "rc=$rc"
  }
  files() { echo "# files"; (cd "$h" && find . -print | sort | while read -r f; do printf '%s %s\n' "$(ls -ld "$f" | cut -c1-10)" "$f"; done); }
  show() { echo "# cat $1"; if [ -f "$h/$1" ]; then n <"$h/$1"; else echo "(none)"; fi; }
  calls() { echo "# ssh calls"; if [ -f "$h.log" ]; then n <"$h.log"; : >"$h.log"; fi; }
  envs=

  fresh basics
  t terminfo show >/dev/null
  "$bin" terminfo show | cksum
  t terminfo status; t terminfo status --json
  t terminfo host ls; t terminfo host ls --json; t terminfo host forget foo
  t terminfo setup --dry-run; t terminfo setup --dry-run --json; files
  t terminfo setup --entry-only --dry-run; t terminfo setup --entry-only; files
  t terminfo status; t terminfo status --json; calls
  t terminfo setup; files; show config/rex/ssh_config; show .ssh/config; calls
  t terminfo status; t terminfo status --json; t terminfo setup --json; calls
  printf 'example.com\nFoo.Local\n' >"$h/config/rex/terminfo-hosts"
  t terminfo host ls; t terminfo host ls --json
  t terminfo status; t terminfo setup; show config/rex/ssh_config
  t terminfo status; t terminfo status --json; calls
  t terminfo host forget foo.local; t terminfo host forget foo.local
  show config/rex/terminfo-hosts; show config/rex/ssh_config
  printf 'good.example\nbad;host\n#c\n\n' >>"$h/config/rex/terminfo-hosts"
  t terminfo host ls; t terminfo status; t terminfo status --json
  t terminfo host install a b; t terminfo host install
  envs=REX_TERM=xterm-256color; t terminfo status
  envs=REX_TERM=auto; t terminfo status --json
  envs='REX_TERM=bad_name='; t terminfo status --json
  envs=REX_TERM=vt100; t terminfo status; t terminfo status --json
  envs='TERM_PROGRAM=rex TERM=xterm-rex'; t terminfo status; t terminfo status --json
  envs=
  t terminfo remove --dry-run; t terminfo remove --dry-run --json
  t terminfo remove; files; show .ssh/config
  t terminfo remove; t terminfo remove --json; t terminfo status
  printf 'Host *\n    ServerAliveInterval 30\n' >"$h/.ssh/config"
  t terminfo setup; show .ssh/config
  printf 'Host *\n    ServerAliveInterval 30\n# Added by "%s terminfo setup". Remove it with "%s terminfo remove".\nInclude "%s/config/rex/ssh_config"\n' "$3" "$3" "$h" >"$h/.ssh/config"
  t terminfo status; t terminfo setup; show .ssh/config
  t terminfo remove; show .ssh/config
  rm -f "$h/.ssh/config"; ln -s /dev/null "$h/.ssh/config"
  t terminfo setup; t terminfo setup --json; t terminfo status; t terminfo remove
  rm -f "$h/.ssh/config"
  printf 'Match exec "/bin/sh -c %s"\n    SetEnv TERM=xterm-256color\n' "'echo %h'" >"$h/config/rex/ssh_config"
  t terminfo status; t terminfo status --json
  t terminfo setup --system --dry-run; t terminfo setup --system --dry-run --json
  t terminfo remove --system --dry-run; t terminfo remove --system --dry-run --json
  calls

  for s in nossh old74 old82 garbled uncond gfail rexterm external; do
    fresh "$s"
    case $s in
      nossh) envs="PATH=$dir/nossh" ;;
      old74) envs=FAKESSH_VERSION=OpenSSH_7.4p1 ;;
      old82) envs=FAKESSH_VERSION=OpenSSH_8.2p1 ;;
      garbled) envs=FAKESSH_VERSION=whatever ;;
      uncond) envs=FAKESSH_SETENV=TERM=xterm-256color ;;
      gfail) envs=FAKESSH_GFAIL=1 ;;
      rexterm) envs=REX_TERM=vt100 ;;
      external) envs=
        mkdir -p "$h/.ssh" "$h/share/rex/ssh_config.d"
        printf 'Match exec "/bin/sh -c %s"\n    SetEnv TERM=xterm-256color\n' "'[ x\$TERM = xxterm-rex ]'" >"$h/share/rex/ssh_config.d/guard.conf"
        printf 'Include "%s/share/rex/ssh_config.d/guard.conf"\n' "$h" >"$h/.ssh/config" ;;
    esac
    t terminfo setup --entry-only
    printf 'example.com\n' >"$h/hosts"; mkdir -p "$h/config/rex"; mv "$h/hosts" "$h/config/rex/terminfo-hosts"
    t terminfo status; t terminfo status --json
    t terminfo setup; t terminfo status; t terminfo setup --json; t terminfo status --json
    calls
  done

  fresh install
  envs="FAKESSH_EXIT=0 FAKESSH_OUT=rex-terminfo-installed"
  t terminfo host install User@Box.example -- -p 2222; calls
  envs="FAKESSH_EXIT=0 FAKESSH_HOSTNAME=real.example FAKESSH_OUT=rex-terminfo-installed"
  t terminfo host install alias; calls
  t terminfo host install alias; show config/rex/terminfo-hosts
  envs=FAKESSH_EXIT=0; t terminfo host install nomark
  envs="FAKESSH_EXIT=127 FAKESSH_ERR=sh:_tic:_not_found"; t terminfo host install notic
  envs="FAKESSH_EXIT=1 FAKESSH_ERR=tic:_bad"; t terminfo host install badtic
  envs="FAKESSH_EXIT=255 FAKESSH_ERR=ssh:_no_route"; t terminfo host install unreachable
  envs="FAKESSH_EXIT=0 FAKESSH_OUT=rex-terminfo-installed"; t terminfo host install 'bad;h'
  envs=; t terminfo setup >/dev/null
  envs="FAKESSH_EXIT=0 FAKESSH_OUT=rex-terminfo-installed"; t terminfo host install fresh.example; show config/rex/ssh_config
  envs="PATH=$dir/nossh"; t terminfo host install y
  calls
}

normref() { perl -pe 's/\brex (terminfo|server)\b/openrex $1/g'; }
transcript "$rex" ref rex | normref >"$dir/ref.txt"
transcript "$openrex" ours openrex >"$dir/ours.txt"
status=0
[ -n "${KEEP:-}" ] && cp "$dir/ref.txt" "$dir/ours.txt" "$KEEP/"
if ! diff -u "$dir/ref.txt" "$dir/ours.txt"; then status=1; fi

# The compiled entries are the same, byte for byte and as infocmp reads them.
for f in x/xterm-rex 78/xterm-rex r/rex 72/rex; do
  cmp "$dir/ref.basics/.terminfo/$f" "$dir/ours.basics/.terminfo/$f" || status=1
done
TERMINFO="$dir/ref.basics/.terminfo" infocmp -x xterm-rex | grep -v "^#" >"$dir/ref.infocmp"
TERMINFO="$dir/ours.basics/.terminfo" infocmp -x xterm-rex | grep -v "^#" >"$dir/ours.infocmp"
diff -u "$dir/ref.infocmp" "$dir/ours.infocmp" || status=1
"$openrex" terminfo show | tic -x -o "$dir/tic" - 2>/dev/null
# tic files an entry under its first letter on Linux, and its hex code on macOS.
ticked=$dir/tic/78/xterm-rex; [ -e "$ticked" ] || ticked=$dir/tic/x/xterm-rex
cmp "$ticked" "$dir/ours.basics/.terminfo/78/xterm-rex" || status=1

# Panes: each server decides TERM from its environment; programs in a pane
# see the same terminal type, capabilities and terminal variables.
panes() { # name, env...
  name=$1; shift
  h=$dir/pane.$name; mkdir -p "$h"
  common="HOME=$h XDG_CONFIG_HOME=$h/config XDG_STATE_HOME=$h/state XDG_DATA_HOME=$h/data XDG_RUNTIME_DIR=$h/run PATH=$dir/fakessh:$syspath"
  env $common "$@" "$rex" server run --listen "unix://$h/ref.sock" --restore=false --state-dir "$h/ref-state" >"$h/ref.log" 2>&1 & a=$!
  env $common "$@" "$openrex" server run --listen "unix://$h/ours.sock" --restore=false --state-dir "$h/ours-state" >"$h/ours.log" 2>&1 & b=$!
  for i in $(seq 1 160); do [ -S "$h/ref.sock" ] && [ -S "$h/ours.sock" ] && break; kill -0 "$a" && kill -0 "$b" || return 1; sleep .05; done
  for side in ref ours; do
    env $common "$rex" --autostart=false --timeout 5s -S "unix://$h/$side.sock" new P --shell=none -- /bin/sh -c '
      printf "TERM=%s\n" "$TERM"; env | grep -E "^(COLORTERM|TERM_PROGRAM|TERM_PROGRAM_VERSION|TERMINFO|TERMINFO_DIRS|TERMCAP|ITERM_SESSION_ID|KITTY_WINDOW_ID|ZELLIJ|ZELLIJ_SESSION_NAME|TMUX|STY|NO_COLOR|COLUMNS)=" | sort
      printf "colors=%s\n" "$(tput colors 2>&1)"; infocmp -x 2>&1 | sed -n 2p; infocmp -x 2>&1 | grep -v "^#" | cksum; echo done; sleep 30' >/dev/null 2>&1 || :
    for i in $(seq 1 50); do
      env $common "$rex" --autostart=false --timeout 5s -S "unix://$h/$side.sock" capture -s P 2>&1 | grep -v '^ *$' >"$h/$side.raw" || :
      grep -q '^done$' "$h/$side.raw" && break; sleep .1
    done
    sed -e 's/^TERM_PROGRAM_VERSION=.*/TERM_PROGRAM_VERSION=V/' "$h/$side.raw" >"$h/$side.out"
  done
  kill "$a" "$b" 2>/dev/null || :; wait "$a" 2>/dev/null || :; wait "$b" 2>/dev/null || :; a= b=
  echo "## pane $name"; if ! diff -u "$h/ref.out" "$h/ours.out"; then status=1; else cat "$h/ours.out"; fi
}
mkdir -p "$dir/pane.ready"
panes none ITERM_SESSION_ID=x KITTY_WINDOW_ID=1 ZELLIJ=0 ZELLIJ_SESSION_NAME=z TMUX=/t STY=s NO_COLOR=1 COLUMNS=80 TERMINFO=/nowhere TERMCAP=x TERM_PROGRAM=iTerm.app
HOME="$dir/pane.ready" XDG_CONFIG_HOME="$dir/pane.ready/config" PATH="$dir/fakessh:$syspath" "$openrex" terminfo setup >/dev/null
panes ready
panes override REX_TERM=vt100
[ "$status" -eq 0 ] && echo "terminfo: reference and OpenRex agree"
exit "$status"
