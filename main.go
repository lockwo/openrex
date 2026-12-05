package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/lockwo/openrex/internal/cli"
	"github.com/lockwo/openrex/internal/macos"
	"github.com/lockwo/openrex/internal/pairing"
	"github.com/lockwo/openrex/internal/script"
	"github.com/lockwo/openrex/internal/server"
	"github.com/lockwo/openrex/internal/settings"
	"github.com/lockwo/openrex/internal/sshaskpass"
	"github.com/lockwo/openrex/internal/tailnet"
	"github.com/lockwo/openrex/internal/transport"
)

// List the shipped assets explicitly. A local log, source map or diagnostic
// left in the build directory must never get embedded in a release binary.
//
//go:embed web/dist/index.html web/dist/app.js web/dist/app.css web/dist/ghostty-vt.wasm
//go:embed web/dist/LICENSE-ghostty-web.txt web/dist/LICENSE-ghostty.txt
var bundle embed.FS

func main() {
	args := os.Args[1:]
	explicit := len(args) >= 2 && args[0] == "__internal" && args[1] == "askpass"
	// As with Rex, the variable makes this binary ssh's askpass helper only
	// when it is run as ssh runs one, with the prompt alone, or explicitly:
	// a terminal that inherits the variable still runs other commands.
	if os.Getenv(sshaskpass.SocketEnv) != "" && (explicit || len(args) == 1) {
		if explicit {
			args = args[2:]
		}
		if err := sshaskpass.Helper(args, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		return
	}
	os.Exit(run(cli.OpenHelperArgs(os.Args[0], args)))
}

func run(args []string) int {
	cli.Serve = serve
	script.Connect = func() (*transport.Server, script.Opener, error) { return cli.Server() }
	script.Hosts = cli.HostLabels
	script.ReachHost = func(label string) (func() (*transport.Server, script.Opener, error), bool) {
		reach, ok := cli.HostServer(label)
		if !ok {
			return nil, false
		}
		return func() (*transport.Server, script.Opener, error) { return reach() }, true
	}
	script.Timeout = cli.RequestTimeout
	cli.External = map[string]func([]string, io.Reader, io.Writer, io.Writer) int{
		"api": script.RunAPI,
		"events": func(args []string, _ io.Reader, stdout, stderr io.Writer) int {
			return script.RunEvents(args, stdout, stderr)
		},
		"do": script.Run,
		"__internal": func(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
			if len(args) > 0 && args[0] == "dial-stdio" {
				return cli.DialStdio(args[1:], stdin, stdout, stderr)
			}
			if len(args) > 0 && args[0] == "askpass" {
				if err := sshaskpass.Helper(args[1:], stdout); err != nil {
					fmt.Fprintln(stderr, "Error:", err)
					return 1
				}
				return 0
			}
			return macos.RunInternal(args, stdout, stderr)
		},
	}
	return cli.Run(args, os.Stdout, os.Stderr)
}

func gateway(api, assets http.Handler, token string, pair *pairing.Controller) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		scheme := "https"
		if r.TLS == nil {
			scheme = "http"
			u := &url.URL{Host: r.Host}
			if !settings.Loopback(u.Hostname()) {
				http.Error(w, "invalid host", http.StatusForbidden)
				return
			}
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != scheme+"://"+r.Host {
			http.Error(w, "cross-origin request denied", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) == 1 {
				api.ServeHTTP(w, r)
				return
			}
			// With --browser-pairing, a browser asks to pair without a
			// credential the server knows; the open window's one-time token
			// admits it. Rex has no such path.
			if pair != nil && pair.BrowserPairing() {
				if r.URL.Path == pairing.BrowserPath {
					pair.ServeBrowserExchange(w, r)
					return
				}
				if pair.ServeDevice(w, r, api) {
					return
				}
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="OpenRex"`)
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"invalid or missing credential"}`))
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", 405)
			return
		}
		assets.ServeHTTP(w, r)
	})
}

// tailscaleControl presents the tailnet controller to the API server.
type tailscaleControl struct{ *tailnet.Controller }

func (t tailscaleControl) Status(ctx context.Context) any { return t.Controller.Status(ctx) }
func (t tailscaleControl) Enable(ctx context.Context, e server.TailscaleEnable) (any, error) {
	return t.Controller.Enable(ctx, tailnet.EnableRequest{Hostname: e.Hostname, AllowMembers: e.AllowMembers, AuthKey: e.AuthKey, AuthKeyFile: e.AuthKeyFile, Tags: e.Tags, ControlURL: e.ControlURL})
}
func (t tailscaleControl) Disable(ctx context.Context) any { return t.Controller.Disable(ctx) }
func (t tailscaleControl) Login(ctx context.Context) (any, error) {
	return t.Controller.Login(ctx)
}
func (t tailscaleControl) Logout(ctx context.Context) (any, error) {
	return t.Controller.Logout(ctx)
}
func (t tailscaleControl) Rename(ctx context.Context, name string) (any, error) {
	return t.Controller.Rename(ctx, name)
}
