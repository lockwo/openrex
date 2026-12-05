#!/bin/sh
# Publish the Windows app as one self-contained OpenRex.exe and zip it with
# its licenses.
#
#   tools/release/winapp.sh VERSION RID [OUTDIR]
#
# RID is win-x64 or win-arm64. The app is a client only: it connects to an
# openrex server, so the zip does not include one.
set -eu

[ $# -ge 2 ] || { echo "usage: $0 VERSION RID [OUTDIR]" >&2; exit 2; }
version=$1 rid=$2 outdir=${3:-bin/release}
case $version in
  '' | *[!A-Za-z0-9.+-]*) echo "bad version: $version" >&2; exit 2 ;;
esac
case $rid in
  win-x64) arch=amd64 ;;
  win-arm64) arch=arm64 ;;
  *) echo "RID must be win-x64 or win-arm64" >&2; exit 2 ;;
esac
# Assembly versions take numbers only: 1.2.3-rc.1 becomes 1.2.3, and
# development builds 0.0.0. The full version is the informational version.
numeric=$(printf '%s\n' "$version" | sed -n 's/^\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')
numeric=${numeric:-0.0.0}

work=$(mktemp -d)
# dotnet on Windows takes Windows paths, not Git Bash's /tmp.
if command -v cygpath >/dev/null 2>&1; then work=$(cygpath -m "$work"); fi
trap 'rm -rf "$work"' EXIT

# A private package folder holds exactly the packages this build used, so
# their license files can be found below.
packages=$work/packages
dotnet publish apps/windows/OpenRex.csproj -c Release -r "$rid" --self-contained true \
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true \
  -p:PublishReferencesDocumentationFiles=false \
  -p:Version="$numeric" -p:InformationalVersion="$version" -p:RestorePackagesPath="$packages" \
  -o "$work/publish"

for f in "$work"/publish/*; do
  [ "$f" = "$work/publish/OpenRex.exe" ] || { echo "publish wrote more than OpenRex.exe: $f" >&2; exit 1; }
done

# license PACKAGE FILE: the one license file named FILE (any case) in the
# restored package PACKAGE.
license() {
  found=$(find "$packages" -mindepth 3 -maxdepth 3 -ipath "$packages/$1/*/$2" -type f)
  [ -n "$found" ] && [ "$(printf '%s\n' "$found" | wc -l)" -eq 1 ] || { echo "want one $2 in package $1, found: ${found:-none}" >&2; exit 1; }
  printf '%s\n' "$found"
}

webview_license=$(license microsoft.web.webview2 license.txt)
webview_notice=$(license microsoft.web.webview2 notice.txt)
netcore_license=$(license "microsoft.netcore.app.runtime.$rid" license.txt)
netcore_notices=$(license "microsoft.netcore.app.runtime.$rid" third-party-notices.txt)
desktop_license=$(license "microsoft.windowsdesktop.app.runtime.$rid" license)

mkdir -p "$outdir"
zip=$outdir/openrex-app_${version}_windows_${arch}.zip
go run ./tools/release/archive -o "$zip" \
  "$work/publish/OpenRex.exe" \
  "LICENSE=LICENSE.txt" \
  "$webview_license=licenses/WebView2-LICENSE.txt" \
  "$webview_notice=licenses/WebView2-NOTICE.txt" \
  "$netcore_license=licenses/dotnet-runtime-LICENSE.txt" \
  "$netcore_notices=licenses/dotnet-runtime-THIRD-PARTY-NOTICES.txt" \
  "$desktop_license=licenses/windowsdesktop-runtime-LICENSE.txt"
echo "$zip"
