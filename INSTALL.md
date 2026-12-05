# Install OpenRex

Download the archive for your system and `SHA256SUMS` from [Releases](https://github.com/lockwo/openrex/releases/latest). The archives contain the `openrex` binary, `LICENSE`, and `NOTICES`.

| System | Server and CLI archive |
| --- | --- |
| macOS, Apple silicon | `openrex_VERSION_darwin_arm64.tar.gz` |
| macOS, Intel | `openrex_VERSION_darwin_amd64.tar.gz` |
| Linux x86-64 / ARM64 | `openrex_VERSION_linux_amd64.tar.gz` / `openrex_VERSION_linux_arm64.tar.gz` |
| FreeBSD x86-64 / ARM64 | `openrex_VERSION_freebsd_amd64.tar.gz` / `openrex_VERSION_freebsd_arm64.tar.gz` |
| Windows x64 / ARM64 | `openrex_VERSION_windows_amd64.zip` / `openrex_VERSION_windows_arm64.zip` |

macOS builds require macOS 13 or later. Linux builds require glibc 2.34 or later and PAM.

## macOS, Linux and FreeBSD

Set `archive` to the file you downloaded. Verify its checksum before extracting or running it.

```sh
archive=openrex_1.0.1_darwin_arm64.tar.gz
expected=$(awk -v file="$archive" '$2 == file {print $1}' SHA256SUMS)
case $(uname -s) in
  Darwin) actual=$(shasum -a 256 "$archive" | cut -d ' ' -f 1) ;;
  FreeBSD) actual=$(sha256 -q "$archive") ;;
  Linux) actual=$(sha256sum "$archive" | cut -d ' ' -f 1) ;;
esac
[ -n "$expected" ] && [ "$actual" = "$expected" ] &&
  tar -xzf "$archive" openrex &&
  sudo install -m 755 openrex /usr/local/bin/openrex
```

If macOS blocks the verified binary, you can clear its quarantine flag with `sudo xattr -d com.apple.quarantine /usr/local/bin/openrex`.

## Windows

In PowerShell, set `$archive` to the file you downloaded. Compare the hash to its entry in `SHA256SUMS` before extracting it.

```powershell
$archive = "openrex_1.0.1_windows_amd64.zip"
Get-FileHash $archive -Algorithm SHA256
$dir = "$env:LOCALAPPDATA\Programs\openrex"
Expand-Archive $archive -DestinationPath $dir -Force
```

Add `$dir` to your user `Path` and open a new terminal.

## Start the server

Stop the Rex server first if it’s running. It uses the same default local endpoint as OpenRex. Stopping a server ends programs in its panes.

```sh
openrex server start
openrex ls
```

On Linux with systemd or on Windows, see `openrex server install --help` for service setup.

## Optional web client

Skip this if you use Rex.app or the local CLI. To enable HTTP for a server that’s already running, stop it first with `openrex server stop`. That ends the programs in its panes. Then start it with:

```sh
openrex server start --http-listen 127.0.0.1:7731
```

Open [127.0.0.1:7731](http://127.0.0.1:7731) and enter the token from `openrex token`. Keep it private. Non-loopback HTTP listeners require TLS (`--tls-cert` and `--tls-key`).

Pairing uses Superlogical’s relays by default. Use `--browser-pairing` to also accept pairing links in the web client. If you override the relay list with `--pairing-relay-list URL`, all paired devices must use the same relays.

## Optional OpenRex apps

These apps are clients only and need a running OpenRex server with an HTTP listener. Use HTTPS to connect from another device.

- **macOS:** Extract `openrex-app_VERSION_macos.zip` and move `OpenRex.app` to Applications. If the release isn’t notarized and macOS blocks the app, verify the download, try opening it once, then use **System Settings → Privacy & Security → Open Anyway**.
- **Windows:** Extract `openrex-app_VERSION_windows_amd64.zip` (or `_arm64.zip`) and run `OpenRex.exe`. It requires the Microsoft Edge WebView2 Runtime. The app is unsigned and may trigger SmartScreen.
- **iPhone and iPad:** There is no downloadable build. Open `apps/apple/OpenRex.xcodeproj` in Xcode, choose the `OpenRexMobile` scheme and your device, and select your signing team. If Xcode asks, change the bundle identifier. On the device, trust your developer certificate under **Settings → General → VPN & Device Management**.

## Build from source

Requires Go 1.27.4 or later, a C compiler (Xcode command line tools on macOS), Node 22 or later, npm, curl, and xz.

```sh
make build
./bin/openrex server run
```

The first build downloads checksum-pinned Zig and Ghostty sources and builds `libghostty-vt`. `make release` builds a local archive. `make release-mac-app` packages the Mac app. The [Release workflow](.github/workflows/release.yml) describes the publishing and signing steps.
