#!/bin/sh
# Build libghostty-vt, the terminal emulator the server links through cgo,
# as Rex 1.0.1 builds it: version 1.0.3-dev+c50ec0bb5 (the 1.0.2 release
# plus the one later libghostty-vt change, in the patch here), ReleaseFast,
# with SIMD, by the Zig that Ghostty's Go bindings pin (0.17.1).
#
#   tools/ghostty/build.sh [GOOS GOARCH]  build the static library for a
#                                          target, by default Go's own
#   tools/ghostty/build.sh zig            print the pinned Zig's path
#   tools/ghostty/build.sh cc GOOS GOARCH print a cgo CC for the target
#                                          (zig cc), for any but darwin
#
# Every download is checked against SHA256SUMS here, and the Zig packages
# Ghostty needs come from its released dependency tarball, so the build
# itself makes no network requests. Downloads and Zig's cache are kept in
# $OPENREX_GHOSTTY_CACHE (default ~/.cache/openrex-ghostty). The library,
# its headers and the licenses of what it contains go to
# internal/server/ghosttyvt/lib/, and a target already built from the same
# inputs is not built again. Darwin targets need a Mac: Ghostty's build
# rewrites the archive with Apple's tools so it uses libSystem's memcpy.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
zig_version=0.17.1
ghostty=libghostty-vt-1.0.2
ghostty_version=1.0.3-dev+c50ec0bb5
patch=$here/libghostty-vt-$ghostty_version.patch
cache=${OPENREX_GHOSTTY_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/openrex-ghostty}
lib=$root/internal/server/ghosttyvt/lib

die() { echo "ghostty: $*" >&2; exit 1; }

# sha256 [FILE] prints the SHA-256 of FILE, or of the input.
sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@" | cut -d ' ' -f 1
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$@" | cut -d ' ' -f 1
  else sha256 -q "$@"; fi
}

# fetch NAME URL... downloads NAME into the cache from the first URL that
# gives the bytes SHA256SUMS lists.
fetch() {
  f_name=$1; shift
  f_want=$(awk -v f="$f_name" '$2 == f { print $1 }' "$here/SHA256SUMS")
  [ -n "$f_want" ] || die "no checksum for $f_name"
  f_out=$cache/$f_name
  [ -f "$f_out" ] && [ "$(sha256 "$f_out")" = "$f_want" ] && return
  mkdir -p "$cache"
  for f_url in "$@"; do
    rm -f "$f_out.part"
    if curl -fsSL --connect-timeout 10 --speed-limit 102400 --speed-time 15 -o "$f_out.part" "$f_url"; then
      [ "$(sha256 "$f_out.part")" = "$f_want" ] && { mv "$f_out.part" "$f_out"; return; }
      echo "ghostty: $f_url does not match its checksum" >&2
    fi
  done
  rm -f "$f_out.part"
  die "could not download $f_name"
}

# zig prints the pinned Zig for this machine, downloading it first.
zig() {
  case $(uname -s)/$(uname -m) in
    Darwin/arm64) host=aarch64-macos ;;
    Darwin/x86_64) host=x86_64-macos ;;
    Linux/x86_64) host=x86_64-linux ;;
    Linux/aarch64 | Linux/arm64) host=aarch64-linux ;;
    FreeBSD/amd64) host=x86_64-freebsd ;;
    FreeBSD/arm64 | FreeBSD/aarch64) host=aarch64-freebsd ;;
    MINGW*/x86_64 | MSYS*/x86_64 | CYGWIN*/x86_64) host=x86_64-windows ;;
    MINGW*/aarch64 | MSYS*/aarch64 | MINGW*/arm64 | MSYS*/arm64) host=aarch64-windows ;;
    *) die "no Zig $zig_version for $(uname -s)/$(uname -m)" ;;
  esac
  dir=zig-$host-$zig_version exe=zig
  case $host in *-windows) file=$dir.zip exe=zig.exe ;; *) file=$dir.tar.xz ;; esac
  if [ ! -x "$cache/$dir/$exe" ]; then
    # Zig asks downloaders to use its community mirrors before ziglang.org.
    mirrors=$(curl -fsS --max-time 10 https://ziglang.org/download/community-mirrors.txt 2>/dev/null | grep '^https://' || :)
    [ -n "$mirrors" ] || mirrors='https://pkg.hexops.org/zig https://ziglang.freetls.fastly.net https://zigmirror.com https://pkg.earth/zig'
    urls=
    for m in $mirrors; do urls="$urls ${m%/}/$file?source=openrex"; done
    # shellcheck disable=SC2086
    fetch "$file" $urls "https://ziglang.org/download/$zig_version/$file"
    rm -rf "${cache:?}/$dir"
    case $file in
      # Git Bash has no unzip, but Windows' own tar (bsdtar) reads zip files.
      *.zip)
        if command -v unzip >/dev/null 2>&1; then
          (cd "$cache" && unzip -q "$file")
        else
          win=$(cygpath -u "${SYSTEMROOT:-${SystemRoot:-C:\\Windows}}")
          "$win/System32/tar.exe" -xf "$(cygpath -w "$cache/$file")" -C "$(cygpath -w "$cache")"
        fi ;;
      *) tar -xJf "$cache/$file" -C "$cache" ;;
    esac
  fi
  # Go on Windows runs Zig by a Windows path, not Git Bash's /c/...
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$cache/$dir/$exe"; else echo "$cache/$dir/$exe"; fi
}

# triple is the Zig target for GOOS GOARCH: macOS 13, as Go and the app
# need, and glibc 2.34, which the Linux release promises.
triple() {
  case $2 in
    amd64) arch=x86_64 ;;
    arm64) arch=aarch64 ;;
    *) die "unsupported GOARCH $2" ;;
  esac
  case $1 in
    darwin) echo "$arch-macos.13.0" ;;
    linux) echo "$arch-linux-gnu.2.34" ;;
    freebsd) echo "$arch-freebsd" ;;
    windows) echo "$arch-windows-gnu" ;;
    *) die "unsupported GOOS $1" ;;
  esac
}

case ${1:-} in
  zig) zig; exit ;;
  cc)
    [ $# = 3 ] || die "usage: $0 cc GOOS GOARCH"
    [ "$2" != darwin ] || die "darwin builds use the Mac's own clang"
    # Separate assignments, so that a Zig that can't be had stops the
    # script instead of printing a CC without a compiler.
    z=$(zig)
    t=$(triple "$2" "$3")
    if [ "$2/$3" = freebsd/arm64 ]; then
      echo "sh $here/freebsd-arm64-cc.sh $z -target $t"
    else
      echo "$z cc -target $t"
    fi
    exit ;;
esac
if [ $# = 2 ]; then goos=$1 goarch=$2
elif [ $# = 0 ]; then goos=$(go env GOOS) goarch=$(go env GOARCH)
else die "usage: $0 [GOOS GOARCH] | zig | cc GOOS GOARCH"; fi
target=$(triple "$goos" "$goarch")
[ "$goos" != darwin ] || [ "$(uname -s)" = Darwin ] || die "darwin targets build on a Mac"
out=$lib/${goos}_$goarch

stamp=$({ cat "$here/SHA256SUMS" "$patch" "$0"; echo "$target"; } | sha256)
if [ -f "$out/libghostty-vt.a" ] && [ -f "$lib/include/ghostty/vt.h" ] && [ "$(cat "$out/stamp" 2>/dev/null)" = "$stamp" ]; then
  exit 0
fi

zig=$(zig)
fetch "$ghostty.tar.gz" "https://release.files.ghostty.org/libghostty-vt/1.0.2/$ghostty.tar.gz"
fetch "$ghostty-deps.tar.gz" "https://release.files.ghostty.org/libghostty-vt/1.0.2/$ghostty-deps.tar.gz"

# A real path: Ghostty's Unicode table generator fails under a symlink
# such as macOS's /tmp.
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
trap 'rm -rf "$work"' EXIT
tar -xzf "$cache/$ghostty.tar.gz" -C "$work"
tar -xzf "$cache/$ghostty-deps.tar.gz" -C "$work"
src=$work/$ghostty deps=$work/$ghostty-deps
(cd "$src" && patch -p1 -s <"$patch")

echo "ghostty: building libghostty-vt $ghostty_version for $target" >&2
(cd "$src" && ZIG_GLOBAL_CACHE_DIR=$cache/zig-global ZIG_LOCAL_CACHE_DIR=$work/zig-local \
  "$zig" build -Demit-lib-vt -Demit-xcframework=false -Doptimize=ReleaseFast \
  -Dtarget="$target" -Dlib-version-string="$ghostty_version" \
  --system "$deps" --prefix "$work/out")
archive=$work/out/lib/libghostty-vt.a
[ "$goos" != windows ] || archive=$work/out/lib/ghostty-vt-static.lib

# The licenses of what the library contains, and of the C runtime that
# zig cc links into a release for any target but darwin.
licenses=$work/licenses
license() { mkdir -p "$licenses/$1"; d=$1; shift; cp "$@" "$licenses/$d/"; }
highway=$deps/N-V-__8AAGmZhABbsPJLfbqrh6JTHsXhY6qCaLAQyx25e0XE
wuffs=$deps/N-V-__8AAP5JWgCGP_AD0teWpa4krRvE9VPZzvviGdbmN4jI
uucode=$(echo "$deps"/uucode-*)
zigdir=$(dirname "$zig")
license "libghostty-vt $ghostty_version (Ghostty)" "$src/LICENSE"
license "Highway (in libghostty-vt)" "$highway/LICENSE" "$highway/LICENSE-BSD3"
license "simdutf (in libghostty-vt)" "$src/pkg/simdutf/vendor/LICENSE-APACHE" "$src/pkg/simdutf/vendor/LICENSE-MIT"
license "Wuffs (in libghostty-vt)" "$wuffs/LICENSE" "$wuffs/LICENSE-APACHE" "$wuffs/LICENSE-MIT"
license "uucode (in libghostty-vt)" "$uucode/LICENSE.md"
# The Unicode Character Database the tables come from. The deps tarball
# leaves out uucode's copy of its license, so it comes from aro's.
license "Unicode Character Database (in libghostty-vt)" "$(echo "$deps"/aro-*)/LICENSE-UNICODE"
rt="Zig $zig_version compiler-rt and C runtime"
case $goos in
  darwin) license "Zig $zig_version compiler-rt (in libghostty-vt)" "$zigdir/LICENSE" ;;
  linux) license "$rt" "$zigdir/LICENSE" "$zigdir/lib/libc/glibc/LICENSES" ;;
  freebsd) license "$rt" "$zigdir/LICENSE" "$zigdir/lib/libc/freebsd/COPYRIGHT" ;;
  windows) license "$rt" "$zigdir/LICENSE" "$zigdir/lib/libc/mingw/COPYING" ;;
esac

rm -rf "$out" "$lib/include.new"
mkdir -p "$out" "$lib/include.new"
cp "$archive" "$out/libghostty-vt.a"
cp -R "$licenses" "$out/licenses"
cp -R "$work/out/include/ghostty" "$lib/include.new/"
rm -rf "$lib/include"
mv "$lib/include.new" "$lib/include"
echo "$stamp" >"$out/stamp"
echo "ghostty: $out/libghostty-vt.a" >&2
