#!/bin/sh
# Build one openrex release archive: the binary, LICENSE and NOTICES.
#
#   tools/release/build.sh VERSION GOOS GOARCH [OUTDIR]
#
# Run from the repository root after building the web client. The binary
# links libghostty-vt through cgo: tools/ghostty/build.sh builds it for the
# target, and zig cc is the C compiler for every target but darwin, which
# uses the Mac's clang. RELAY_LIST, if set, replaces the default
# relay-list URL (a backup release); --pairing-relay-list still overrides it.
# SOURCE_DATE_EPOCH, if set, timestamps the archive's files.
set -eu

[ $# -ge 3 ] || { echo "usage: $0 VERSION GOOS GOARCH [OUTDIR]" >&2; exit 2; }
version=$1 goos=$2 goarch=$3 outdir=${4:-bin/release}

case $version in
  '' | *[!A-Za-z0-9.+-]*) echo "bad version: $version" >&2; exit 2 ;;
esac
[ -f web/dist/index.html ] || { echo "build the web client first: npm run build --prefix web" >&2; exit 1; }

ldflags="-s -w -X github.com/lockwo/openrex/internal/buildinfo.version=$version"
if [ -n "${RELAY_LIST:-}" ]; then
  case $RELAY_LIST in
    https://*) ;;
    *) echo "RELAY_LIST must be an https URL" >&2; exit 2 ;;
  esac
  case $RELAY_LIST in
    *[[:space:]\'\"\\]*) echo "RELAY_LIST must not contain spaces, quotes or backslashes" >&2; exit 2 ;;
  esac
  ldflags="$ldflags -X github.com/lockwo/openrex/internal/pairing/relaylist.URL=$RELAY_LIST"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

exe=openrex ext=tar.gz license=LICENSE notices=NOTICES
if [ "$goos" = windows ]; then
  exe=openrex.exe ext=zip license=LICENSE.txt notices=NOTICES.txt
fi

sh tools/ghostty/build.sh "$goos" "$goarch"
export CGO_ENABLED=1
cc=
[ "$goos" = darwin ] || cc=$(sh tools/ghostty/build.sh cc "$goos" "$goarch")

# Without a deployment target, cgo compiles and links for the build
# machine's macOS release. Go itself needs macOS 13, as does the app. The
# flag goes in CGO_CFLAGS too, because Go's build cache does not key on
# MACOSX_DEPLOYMENT_TARGET and would reuse objects built for a newer macOS.
if [ "$goos" = darwin ]; then
  export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"
  export CGO_CFLAGS="${CGO_CFLAGS:--O2 -g} -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
  export CGO_LDFLAGS="${CGO_LDFLAGS:--O2 -g} -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
fi
# The VCS stamp gives server.version its commit and build time.
CC=$cc GOOS=$goos GOARCH=$goarch go build -trimpath -buildvcs=auto -ldflags "$ldflags" -o "$work/$exe" .

# A binary this machine can run must report the version it was built as.
if [ "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" = "$goos/$goarch" ]; then
  got=$("$work/$exe" version | head -n 1)
  [ "$got" = "openrex $version" ] || { echo "openrex version printed '$got', want 'openrex $version'" >&2; exit 1; }
fi

go run ./tools/release/notices -web web/dist -native "internal/server/ghosttyvt/lib/${goos}_$goarch/licenses" -o "$work/NOTICES" "$work/$exe"

mkdir -p "$outdir"
archive=$outdir/openrex_${version}_${goos}_${goarch}.$ext
go run ./tools/release/archive -o "$archive" "$work/$exe" "LICENSE=$license" "$work/NOTICES=$notices"
echo "$archive"
