# openrex

[Rex](https://www.superlogical.com/rex), but open.

OpenRex reimplements Rex’s terminal server and CLI. Use them with Rex.app, or opt in to OpenRex’s browser client and its macOS, Windows and iOS apps.

## Install the server and CLI

Download the archive for your system from the [latest release](https://github.com/lockwo/openrex/releases/latest), along with `SHA256SUMS`. Each archive holds the `openrex` binary, its `LICENSE` and `NOTICES` (third-party licenses).

| System | Archive |
| --- | --- |
| macOS, Apple silicon | `openrex_VERSION_darwin_arm64.tar.gz` |
| macOS, Intel | `openrex_VERSION_darwin_amd64.tar.gz` |
| Linux x86-64 / ARM64 | `openrex_VERSION_linux_amd64.tar.gz` / `_linux_arm64.tar.gz` |
| FreeBSD x86-64 / ARM64 | `openrex_VERSION_freebsd_amd64.tar.gz` / `_freebsd_arm64.tar.gz` |
| Windows x64 / ARM64 | `openrex_VERSION_windows_amd64.zip` / `_windows_arm64.zip` |

### macOS, Linux, FreeBSD

```sh
version=1.2.3        # the release you want, without the v
target=linux_amd64   # from the table above
base=https://github.com/lockwo/openrex/releases/download/v$version
curl -LO "$base/openrex_${version}_${target}.tar.gz" -LO "$base/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS   # on macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
tar -xzf "openrex_${version}_${target}.tar.gz" openrex
sudo install openrex /usr/local/bin/       # or any directory on your PATH
openrex server start
```

macOS stops a binary downloaded with a web browser from running. Download with `curl` as above, or clear the flag with `xattr -d com.apple.quarantine openrex`.

The macOS builds and the Mac app need macOS 13 or later. The Linux builds need glibc 2.34 or newer (Ubuntu 22.04, Debian 12, RHEL 9 or later) and PAM.

### Windows

In PowerShell, in the folder you downloaded to:

```powershell
$version = "1.2.3"; $arch = "amd64"   # or arm64
Get-FileHash "openrex_${version}_windows_${arch}.zip" -Algorithm SHA256   # compare with SHA256SUMS
$dir = "$env:LOCALAPPDATA\Programs\openrex"
Expand-Archive "openrex_${version}_windows_${arch}.zip" -DestinationPath $dir
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$dir", "User")
```

Open a new terminal, then run `openrex server start`.

### Use it

The CLI and Rex.app connect over the local socket (a named pipe on Windows). No HTTP listener is opened by default.

To start the server at boot instead of by hand, see `openrex server install --help` (Linux with systemd, and Windows).

### Optional web client

For the browser or the OpenRex apps, start the server with `openrex server start --http-listen 127.0.0.1:7731`. If the server is already running, stop it first. Stopping it ends the programs in its panes.

Open `http://127.0.0.1:7731` and paste the token that `openrex token` prints. The token grants shell access as your user, so keep it private.

## Optional OpenRex apps

The apps are clients only. They connect to an OpenRex server that is already running, by its address or a pairing link, so install the server first.

### Mac

Download `openrex-app_VERSION_macos.zip` (Apple silicon and Intel), unzip it and move `OpenRex.app` to Applications.

Release builds are not notarized unless the release notes say so, so macOS refuses to open the app the first time. Right-click the app, choose Open, then Open again. On macOS 15 and later, try to open it once, then go to System Settings, Privacy & Security, and click Open Anyway. Or, in Terminal:

```sh
xattr -dr com.apple.quarantine /Applications/OpenRex.app
```

### Windows

Download `openrex-app_VERSION_windows_amd64.zip` (or `_arm64`), unzip it, and run `OpenRex.exe`. It needs the Microsoft Edge WebView2 Runtime, which Windows 10 and 11 normally include.

The app is not signed, so SmartScreen may warn the first time. Click More info, then Run anyway.

### iPhone and iPad

There is no App Store or downloadable build. Build it yourself with Xcode and your own Apple ID:

1. Open `apps/apple/OpenRex.xcodeproj` and choose the OpenRexMobile scheme and your device.
2. Under the OpenRexMobile target's Signing & Capabilities, pick your team (a free Apple ID works) and, if Xcode asks, change the bundle identifier to one of your own.
3. Run. On the device, trust your developer certificate in Settings, General, VPN & Device Management.

## OpenRex and Rex

OpenRex is a drop-in replacement for Rex. It uses the same socket (the Rex named pipe on Windows), state and config paths, and speaks the same API, so Rex's clients and apps work with an OpenRex server and `openrex` works with a Rex server.

Because they share a socket, run either the Rex server or the OpenRex server on a machine, not both. Stop one (`openrex server stop`, or Rex's equivalent) before starting the other.

## Pairing

Pairing lets a phone, tablet or browser connect to a server without the token. Like Rex, OpenRex pairs devices through Superlogical's relays by default, using the relay list Superlogical publishes. Rex's own apps pair with an OpenRex server the same way. See `openrex token --help` for the steps.

A release built for a different relay list says so in its release notes. `--pairing-relay-list` (below) chooses one for a single server, and every device paired with it must use the same relays.

## OpenRex-only options

These `openrex server run` and `openrex server start` options are not in Rex:

- `--http-listen ADDRESS` opts in to serving the web client, OpenRex apps and CLI over HTTP, using an access token. `--tls-cert FILE` and `--tls-key FILE` serve it over HTTPS.
- `--browser-pairing` also lets a browser pair over that listener, by pasting a pairing link on the server's own web page.
- `--pairing-relay-list URL` pairs devices through the relays that the relay list at URL names, instead of Superlogical's.

`openrex token` prints the access token for the local server. It is also OpenRex-only.

## Build from source

Requires Go 1.27.4 or newer, a C compiler (Xcode's command line tools on macOS), Node 22 or newer, npm, curl and xz.

The terminal emulator is Ghostty's libghostty-vt, linked through cgo, as Rex links it. `make build` first runs `tools/ghostty/build.sh`, which downloads a pinned Zig and Ghostty's source, checks them against `tools/ghostty/SHA256SUMS`, and builds the library into `internal/server/ghosttyvt/lib` (about two minutes, once). Downloads are kept in `~/.cache/openrex-ghostty`.

```sh
git clone https://github.com/lockwo/openrex
cd openrex
make build
./bin/openrex server run
```

`make release` builds this machine's release archive into `bin/release`, and `make release-mac-app` the Mac app.

## Releasing

Pushing a tag such as `v1.2.3` builds every archive and app and publishes a GitHub release with their checksums. Running the Release workflow by hand builds the same files as a workflow artifact without publishing anything. Its `relay_list` input builds them with a different default relay list, for a backup release.

If the repository has the secrets `APPLE_DEVELOPER_ID_P12` (a base64 Developer ID Application certificate), `APPLE_DEVELOPER_ID_P12_PASSWORD`, `APPLE_ID`, `APPLE_TEAM_ID` and `APPLE_APP_PASSWORD` (an app-specific password), the Mac app is signed with Developer ID and notarized. Without them it is signed ad hoc.
