#!/bin/sh
# cgo's C compiler for freebsd/arm64: zig cc, whose linker is LLD, FreeBSD's
# own linker on arm64 and the one Rex's FreeBSD builds link with. Go's
# linker asks for GNU ld there (Go issue 35197): it adds -fuse-ld=bfd and
# fails the build when -Wl,--version does not name GNU ld. This drops that
# flag and fails the version check, which Go then skips.
#
#   freebsd-arm64-cc.sh ZIG ARGS...
zig=$1
shift
for a do
  shift
  case $a in
    -fuse-ld=bfd) ;;
    -Wl,--version) echo "freebsd-arm64-cc.sh: the linker is LLD, not GNU ld" >&2; exit 1 ;;
    *) set -- "$@" "$a" ;;
  esac
done
exec "$zig" cc "$@"
