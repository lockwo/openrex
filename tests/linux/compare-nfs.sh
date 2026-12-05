#!/bin/sh
# Usage: sh tests/linux/compare-nfs.sh REX OPENREX
#
# Compare how Rex and OpenRex share a state directory between machines.
# Runs as root on Linux (tests/linux/guest.sh runs it in the VM), with
# nfs-kernel-server installed, and drives both programs as alice (or
# $OPENREX_NFS_USER).
#
# It exports a directory over NFS and mounts it on this machine. Each
# simulated machine is a mount namespace with its own /etc, a copy whose
# machine-id differs (Rex ignores a machine-id file that is itself a mount
# point, so the whole of /etc is replaced), its own runtime directory, and
# the shared HOME. Machines A and B have IDs, Z has none. All of them share
# this kernel, so every lock they take counts as this machine's: a server
# on another machine is a lock taken through the exported directory, on
# the NFS server's side.
#
# Every program runs the same scenario on a fresh directory on NFS and
# then on the local disk: A's server with --state-dir and sessions, B's
# CLI and server on the same directory while A's runs and after it stops,
# server stop --discard from B, the default state directories under HOME
# (the CLI's own and the server's), a directory Z's server runs in that no
# machine owns, one whose owner file goes while A's server runs, and one
# that a server on the NFS server holds. After each step every file below
# the directory and the runtime directories is listed with its type, mode
# and content, and each command's output and status is recorded. What
# each program keeps in a server's servers/ID/snapshot is its own format
# and is not listed.
set -eu
rex=${1:?path to reference Rex CLI}; openrex=${2:?path to built OpenRex}
rex=$(cd "$(dirname "$rex")" && pwd)/$(basename "$rex"); openrex=$(cd "$(dirname "$openrex")" && pwd)/$(basename "$openrex")
[ "$(id -u)" = 0 ] || { echo "compare-nfs.sh mounts NFS and must run as root" >&2; exit 2; }
user=${OPENREX_NFS_USER:-alice}
id "$user" >/dev/null
export LC_ALL=C
dir=$(mktemp -d /tmp/openrex-nfs.XXXXXX); chmod 755 "$dir"
export_dir=$(mktemp -d /srv/openrex-nfs.XXXXXX); chmod 755 "$export_dir"
local_dir=$(mktemp -d /var/tmp/openrex-nfs.XXXXXX); chmod 755 "$local_dir"
mnt=$dir/nfs; mkdir "$mnt"
bg= holder=
leases=$(cat /proc/sys/fs/leases-enable)
cleanup() {
  [ -z "$holder" ] || kill "$holder" 2>/dev/null || :
  for pid in $bg; do kill "$pid" 2>/dev/null || :; done
  for f in $(find "$dir/rt" -name runtime.json 2>/dev/null); do
    pid=$(jq -r .pid "$f" 2>/dev/null || :); [ -z "$pid" ] || kill "$pid" 2>/dev/null || :
  done
  for pid in $bg $holder; do wait "$pid" 2>/dev/null || :; done
  pkill -f "$dir/" 2>/dev/null || :; pkill -f "$local_dir/" 2>/dev/null || :
  for _ in 1 2 3 4 5 6 7 8 9 10; do mountpoint -q "$mnt" || break; umount "$mnt" 2>/dev/null || sleep 1; done
  mountpoint -q "$mnt" && umount -l "$mnt"
  exportfs -u "127.0.0.1:$export_dir" 2>/dev/null || :
  echo "$leases" >/proc/sys/fs/leases-enable
  rm -rf "$dir" "$export_dir" "$local_dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# The NFS server would hand this machine delegations of the files it
# opens, and removing the export at the end would wait for this machine
# to give them back. Without leases it hands out none.
echo 0 >/proc/sys/fs/leases-enable
# Starting the server when it does not run yet; a restart would begin a
# grace period in which locks wait.
systemctl start nfs-server
exportfs -o rw,sync,no_subtree_check,insecure,no_root_squash "127.0.0.1:$export_dir"
mount -t nfs -o vers=4.2 "127.0.0.1:$export_dir" "$mnt"
[ "$(stat -f -c %T "$mnt")" = nfs ] || { echo "$mnt is not NFS" >&2; exit 1; }

# Each machine's /etc. /var/lib/dbus/machine-id, Rex's second source,
# becomes an empty directory's, so only /etc/machine-id names a machine.
mkdir -m 700 "$dir/etc" "$dir/nodbus"
for m in A B Z; do
  cp -a /etc "$dir/etc/$m"
  case $m in A) id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;; B) id=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb ;; Z) id= ;; esac
  printf '%s\n' "$id" >"$dir/etc/$m/machine-id"; chmod 444 "$dir/etc/$m/machine-id"
done

# on MACHINE PROGRAM ARGS... runs a program as the user on MACHINE, from
# the shared HOME, with a clean environment.
on() {
  _m=$1; shift
  unshare -m --propagation private sh -c '
    mount --bind "$1" /etc || exit 125
    if [ -d /var/lib/dbus ]; then mount --bind "$2" /var/lib/dbus || exit 125; fi
    cd "$3" || exit 125
    shift 3; exec runuser -u "$@"' sh "$dir/etc/$_m" "$dir/nodbus" "$H" "$user" -- env -i HOME="$H" USER="$user" LOGNAME="$user" \
    SHELL=/bin/sh LANG=C.UTF-8 XDG_RUNTIME_DIR="$R/run$_m" PATH=/usr/bin:/bin "$@"
}
prog() { if [ "$run" = ref ]; then echo "$rex"; else echo "$openrex"; fi; }
# c MACHINE ARGS... runs the program's CLI on MACHINE and records its
# output and status.
c() {
  _m=$1; shift
  st=0; on "$_m" "$(prog)" --autostart=false --timeout 5s "$@" </dev/null >"$dir/out" 2>&1 || st=$?
  echo "\$ $_m: $* -> $st" | norm
  norm <"$dir/out" | sed 's/^/    /'
}
# sock MACHINE NAME is the socket of a server serve starts: the default one
# for "server", NAME.sock beside it, or NAME below the runtime directory
# when NAME is a path.
sock() {
  case $2 in
    server) echo "$R/run$1/rex/server.sock" ;;
    */*) echo "$R/run$1/$2" ;;
    *) echo "$R/run$1/rex/$2.sock" ;;
  esac
}
# serve MACHINE NAME ARGS... starts a server on MACHINE in the background
# and waits until it listens or exits.
serve() {
  _m=$1 _n=$2; shift 2
  _sock=$(sock "$_m" "$_n") _log=$dir/log.$run.$_m.$(echo "$_n" | tr / _); : >"$_log"; chmod 666 "$_log"
  [ "$_n" = server ] || set -- --listen "unix://$_sock" "$@"
  echo "\$ $_m: server run $*" | norm
  [ "$run" = ref ] || set -- --http-listen 127.0.0.1:0 "$@"
  on "$_m" "$(prog)" server run "$@" </dev/null >>"$_log" 2>&1 &
  _pid=$!; bg="$bg $_pid"; eval "srv_$_m$(echo "$_n" | tr -c 'a-z\n' _)=$_pid"
  for _ in $(seq 1 200); do [ -S "$_sock" ] && break; kill -0 "$_pid" 2>/dev/null || break; sleep .05; done
  if [ -S "$_sock" ]; then
    sleep .3; echo "    listening"
  else
    st=0; wait "$_pid" || st=$?
    echo "    exited $st"
    grep -E '^(Error|error|ERROR)' "$_log" | norm | sed 's/^/    /'
  fi
}
# stop MACHINE NAME [ARGS...] stops a server serve started, as REX_SERVER
# names it, and waits for it to exit.
stop() {
  _m=$1 _n=$2; shift 2
  st=0; on "$_m" env REX_SERVER="unix://$(sock "$_m" "$_n")" "$(prog)" --autostart=false --timeout 5s server stop "$@" </dev/null >"$dir/out" 2>&1 || st=$?
  echo "\$ $_m: server stop ($_n) $* -> $st" | norm
  norm <"$dir/out" | sed 's/^/    /'
  _v=srv_$_m$(echo "$_n" | tr -c 'a-z\n' _); eval "_pid=\${$_v:-}"
  [ -n "$_pid" ] || return 0
  for _ in $(seq 1 200); do kill -0 "$_pid" 2>/dev/null || break; sleep .05; done
  if kill -0 "$_pid" 2>/dev/null; then echo "    (still running, killed)"; kill "$_pid"; fi
  wait "$_pid" 2>/dev/null || :
  eval "$_v="
  sleep .2
}
norm() {
  sed -E -e "s#$base#BASE#g; s#$R#RT#g; s#$dir#DIR#g" \
    -e 's/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/UUID/g; s/[0-9a-f]{64}/HASH/g' \
    -e 's#/[0-9]+-[0-9a-f]{16}#/PID-TOKEN#g; s#agent/[0-9a-f]{8}#agent/AGENT#g; s#/([ts])-[0-9a-f]{12}#/\1-ID#g' \
    -e 's/"pid": ?[0-9]+/"pid":N/g; s/"start_id": ?"[^"]*"/"start_id":T/g; s/"(updated_at|seen|created_at|since)": ?"[^"]*"/"\1":T/g; s/"build":"[^"]*"/"build":B/g' \
    -e "s/$(hostname)/HOSTNAME/g; s/openrex/rex/g; s/OpenRex/Rex/g"
}
# snap lists the run's files after step $1: the directory on the file
# system under test, then the machines' runtime directories. Rex keeps
# no token, and OpenRex's CLI state is in its configuration directory.
# A server lock's record of its holder is shown by holder while the server
# runs: Rex does not always clear it as it stops.
snap() {
  echo "## $1"
  list "$base" | norm | sed -E \
    -e 's#^home/(\.local/state/rex|\.config/rex/state)#STATEROOT#' \
    -e '/^home\/(\.local|\.local\/state|\.config|\.config\/rex|\.config\/rex\/token) /d' \
    -e '/servers\/HASH\/snapshot\//d; s#(/snapshot\.lock [0-7]+ file).*#\1#' | sort
  list "$R" | norm | sort | sed 's/^/rt: /'
}
# holder shows the record in the server lock of the server in DIR that
# listens on the default socket of MACHINE.
holder() {
  _sum=$(printf %s "unix://$(sock "$1" server)" | sha256sum | cut -d' ' -f1)
  echo "lock record: $(norm <"$2/servers/$_sum/snapshot.lock")"
}
list() {
  perl -MFile::Find -e '
    my $root = shift; my @out;
    find({ no_chdir => 1, wanted => sub {
      my @s = lstat($_); my $rel = substr($_, length($root) + 1);
      return if $rel eq "";
      my $what;
      if (-l _) { $what = "link " . readlink($_) }
      elsif (-d _) { $what = "dir" }
      elsif (-S _) { $what = "socket" }
      elsif (-p _) { $what = "fifo" }
      elsif (-f _) {
        open(my $f, "<", $_) or die "$_: $!"; binmode $f; local $/; my $c = <$f> // "";
        if (length($c) <= 400 && $c !~ /[\x00-\x08\x0e-\x1f]/) { $c =~ s/\n/\\n/g; $what = "file \"$c\"" }
        else { $what = "file " . length($c) . " bytes" }
      } else { $what = "other" }
      push @out, sprintf("%s %04o %s", $rel, $s[2] & 07777, $what);
    }}, $root);
    print "$_\n" for sort @out;' "$1"
}
# hold DIR stands for a server on the NFS server, or on this disk, that
# runs from DIR: it holds the lock of a server below DIR through the
# exported directory, where this machine's kernel does not see it.
hold() {
  _lock=$1/servers/$(printf '%064d' 0)/snapshot.lock
  case $fs in nfs) _lock=$export_dir/${_lock#"$mnt"/} ;; esac
  mkdir -p "$(dirname "$_lock")"; : >"$_lock"; chown -R "$user" "$1"
  python3 -c 'import fcntl, sys, time
f = open(sys.argv[1], "r+"); fcntl.lockf(f, fcntl.LOCK_EX); print("held", flush=True); time.sleep(600)' "$_lock" >"$dir/held" &
  holder=$!
  for _ in $(seq 1 100); do [ -s "$dir/held" ] && break; sleep .05; done
}
release() { kill "$holder"; wait "$holder" 2>/dev/null || :; holder=; rm -f "$dir/held"; }

exercise() {
  echo "# $fs"
  base=$top/$run; R=$dir/rt/$fs-$run; H=$base/home
  mkdir -p "$H" "$R"; chown "$user" "$base" "$H"; chmod 755 "$R"
  for m in A B Z; do mkdir -m 700 "$R/run$m"; chown "$user" "$R/run$m"; done
  # A's server claims a fresh --state-dir and keeps its sessions there.
  serve A server --state-dir "$base/state"
  c A new one --shell=none -- /bin/cat; c A new two --shell=none -- /bin/cat; c A ls -q
  snap "A's server in a fresh --state-dir, two sessions"
  # B uses the same directory while A's server runs.
  serve B server --state-dir "$base/state"
  c B new three --shell=none -- /bin/cat; c B ls -q
  holder A "$base/state"; holder B "$base/state/machines/$(ls "$base/state/machines")"
  snap "B's server in A's --state-dir while A's runs"
  stop B server
  serve B server --state-dir "$base/state" --restore=false
  stop B server
  snap "B's server with --restore=false"
  stop A server
  serve B server --state-dir "$base/state"; c B ls -q
  snap "B's server after A's stopped"
  stop B server --discard --state-dir "$base/state"
  stop B server --discard --state-dir "$base/state"
  snap "B's server stopped with --discard, twice"
  serve A server --state-dir "$base/state"; c A ls -q
  stop A server
  snap "A's server again"
  # The CLI's own state directory, under the shared HOME.
  c A home; c A home set unix:///nonexistent/a.sock; c A home
  c B home; c B home set unix:///nonexistent/b.sock; c B home; c A home
  snap "home set on A, then B"
  c B home unset; c A home
  snap "home unset on B"
  # The servers' default state directory, under the shared HOME.
  serve A server; c A new four --shell=none -- /bin/cat
  serve B server; c B new five --shell=none -- /bin/cat
  c A ls -q; c B ls -q
  snap "A's and B's servers in the default state directory"
  stop A server; stop B server
  # A directory no machine owns, which Z's server runs in.
  serve Z server --state-dir "$base/unowned"
  c Z new six --shell=none -- /bin/cat
  snap "Z's server, with no machine ID, in a fresh --state-dir"
  serve B server --state-dir "$base/unowned"; c B ls -q
  snap "B's server in it while Z's runs"
  stop B server
  stop Z server
  serve B server --state-dir "$base/unowned"; c B ls -q
  stop B server
  snap "B's server in it after Z's stopped"
  # A directory whose owner file goes while A's server runs.
  serve A server --state-dir "$base/orphan"
  c A new seven --shell=none -- /bin/cat
  rm "$base/orphan/machine-owner"
  serve A second --state-dir "$base/orphan"
  serve A other/server.sock --state-dir "$base/orphan"
  serve B server --state-dir "$base/orphan"
  snap "A's other servers and B's in it, its owner file removed while A's runs"
  stop B server; stop A other/server.sock; stop A server
  snap "every server stopped"
  # A directory that a server on another machine runs from.
  hold "$base/remote"
  serve B server --state-dir "$base/remote"; c B new eight --shell=none -- /bin/cat
  snap "B's server in a directory a server elsewhere holds"
  stop B server
  release
  serve B server --state-dir "$base/remote"; c B ls -q
  stop B server
  snap "B's server in it after that server stopped"
}

status=0
for fs in nfs local; do
  case $fs in nfs) top=$mnt ;; local) top=$local_dir ;; esac
  for run in ref openrex; do
    start=$(date +%s)
    exercise >"$dir/$fs-$run.txt" 2>&1
    echo "$fs $run: $(($(date +%s) - start))s" >&2
  done
  if diff -u "$dir/$fs-ref.txt" "$dir/$fs-openrex.txt"; then
    echo "$fs: OpenRex matches Rex ($(grep -c '^## ' "$dir/$fs-ref.txt") steps)"
  else
    status=1
  fi
done
[ -z "${OPENREX_NFS_KEEP:-}" ] || cp "$dir"/*.txt "$OPENREX_NFS_KEEP"/
exit "$status"
