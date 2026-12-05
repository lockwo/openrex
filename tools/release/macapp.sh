#!/bin/sh
# Build OpenRex.app for macOS (arm64 and x86_64) and zip it.
#
#   tools/release/macapp.sh VERSION [OUTDIR]
#
# The app is signed ad hoc unless MAC_SIGN_IDENTITY names a Developer ID
# Application identity in the keychain. Then it is signed with the hardened
# runtime and, if APPLE_ID, APPLE_TEAM_ID and APPLE_APP_PASSWORD are set,
# notarized and stapled. BUILD_NUMBER sets CFBundleVersion (default 1).
set -eu

[ $# -ge 1 ] || { echo "usage: $0 VERSION [OUTDIR]" >&2; exit 2; }
version=$1 outdir=${2:-bin/release}
case $version in
  '' | *[!A-Za-z0-9.+-]*) echo "bad version: $version" >&2; exit 2 ;;
esac
# CFBundleShortVersionString takes numbers only: 1.2.3-rc.1 becomes 1.2.3,
# and development builds 0.0.0.
short=$(printf '%s\n' "$version" | sed -n 's/^\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')
short=${short:-0.0.0}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

xcodebuild -project apps/apple/OpenRex.xcodeproj -scheme OpenRexMac -configuration Release \
  -destination 'generic/platform=macOS' -derivedDataPath "$work/derived" \
  ARCHS='arm64 x86_64' ONLY_ACTIVE_ARCH=NO \
  CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual DEVELOPMENT_TEAM= \
  build >"$work/xcodebuild.log" 2>&1 || { tail -n 50 "$work/xcodebuild.log" >&2; exit 1; }
app=$work/OpenRex.app
ditto "$work/derived/Build/Products/Release/OpenRex.app" "$app"

plist=$app/Contents/Info.plist
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $short" -c "Set :CFBundleVersion ${BUILD_NUMBER:-1}" "$plist"

if [ -n "${MAC_SIGN_IDENTITY:-}" ]; then
  codesign --force --options runtime --timestamp --sign "$MAC_SIGN_IDENTITY" "$app"
else
  codesign --force --sign - "$app"
fi
codesign --verify --strict --verbose=2 "$app"

if [ -n "${MAC_SIGN_IDENTITY:-}" ] && [ -n "${APPLE_ID:-}" ] && [ -n "${APPLE_TEAM_ID:-}" ] && [ -n "${APPLE_APP_PASSWORD:-}" ]; then
  ditto -c -k --keepParent "$app" "$work/notarize.zip"
  xcrun notarytool submit "$work/notarize.zip" --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" \
    --password "$APPLE_APP_PASSWORD" --wait --output-format json >"$work/notary.json"
  status=$(plutil -extract status raw -o - "$work/notary.json")
  if [ "$status" != Accepted ]; then
    id=$(plutil -extract id raw -o - "$work/notary.json")
    echo "notarization: $status" >&2
    xcrun notarytool log "$id" --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" --password "$APPLE_APP_PASSWORD" >&2 || true
    exit 1
  fi
  xcrun stapler staple "$app"
  xcrun stapler validate "$app"
  spctl --assess --type execute --verbose=2 "$app"
fi

mkdir -p "$outdir"
zip=$outdir/openrex-app_${version}_macos.zip
rm -f "$zip"
ditto -c -k --keepParent "$app" "$zip"
echo "$zip"
