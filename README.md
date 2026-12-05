# OpenRex

OpenRex is an open-source implementation of the [Rex](https://www.superlogical.com/rex) terminal server and CLI. Use Rex.app or `openrex` to manage sessions. Terminals run on native Ghostty.

## Install

Get the server and CLI from [Releases](https://github.com/lockwo/openrex/releases/latest). See [INSTALL.md](INSTALL.md) for platform-specific steps, checksums and app downloads.

Stop Rex before starting OpenRex. They share the default local socket (named pipe on Windows) but save sessions separately.

```sh
openrex server start
openrex ls
```

Then open Rex.app as usual.

## Optional browser client

HTTP is off by default. To use the browser client or an OpenRex app, start the server with:

```sh
openrex server start --http-listen 127.0.0.1:7731
```

Open [127.0.0.1:7731](http://127.0.0.1:7731) and enter the token from `openrex token`. The token grants shell access. If the server is already running, [restart it with the flag](INSTALL.md#optional-web-client) first.

## Build

Run `make build` to produce `bin/openrex`. See [build requirements](INSTALL.md#build-from-source).

## License

[CC0](LICENSE).
