// Package endpoint parses the endpoints that server run listens on, with
// Rex's forms and messages, and names the local server's default socket.
package endpoint

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Kind is how a listener accepts and identifies its callers.
type Kind int

const (
	Unix         Kind = iota // unix://PATH or an absolute path
	Pipe                     // a Windows named pipe
	TCP                      // HOST:PORT or http://HOST:PORT
	HTTPS                    // https://HOST:PORT, OpenRex's TLS listener
	Tailnet                  // tailnet://[HOST]:PORT, through the host's tailscaled
	TailnetServe             // tailnet-serve:///PATH, for Tailscale Serve
	LoginServer              // login-server:///PATH, for the login server
)

// Endpoint is one parsed endpoint. Raw is the text it was configured with.
type Endpoint struct {
	Kind Kind
	Raw  string
	// Path is the socket or pipe path; Addr is the TCP address.
	Path, Addr string
}

// Parse reads an endpoint as Rex's server run does.
func Parse(raw string) (Endpoint, error) {
	if strings.HasPrefix(raw, `\\.\pipe\`) || strings.HasPrefix(raw, "npipe:") {
		return parsePipe(raw)
	}
	if IsPath(raw) {
		return Endpoint{Kind: Unix, Raw: raw, Path: filepath.Clean(raw)}, nil
	}
	scheme, _, hasScheme := strings.Cut(raw, "://")
	if !hasScheme {
		if _, _, err := net.SplitHostPort(raw); err != nil {
			return Endpoint{}, fmt.Errorf("parsing TCP listen address %q: %w", raw, err)
		}
		return Endpoint{Kind: TCP, Raw: raw, Addr: raw}, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Endpoint{}, fmt.Errorf("parsing server endpoint %q: %w", raw, err)
	}
	switch scheme {
	case "unix":
		if u.Host != "" {
			return Endpoint{}, fmt.Errorf("Unix server endpoint %q must not include a host", raw)
		}
		if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
			return Endpoint{}, fmt.Errorf("server endpoint %q must not include a query or fragment", raw)
		}
		if !strings.HasPrefix(u.Path, "/") {
			return Endpoint{}, fmt.Errorf("Unix server endpoint %q must contain an absolute path", raw)
		}
		return Endpoint{Kind: Unix, Raw: raw, Path: URLPath(u.Path)}, nil
	case "http", "https":
		if u.Hostname() == "" {
			return Endpoint{}, fmt.Errorf("server endpoint %q must include a host", raw)
		}
		if u.Path != "" && u.Path != "/" {
			return Endpoint{}, errors.New("HTTP listen endpoints must not include a path")
		}
		addr := u.Host
		if u.Port() == "" {
			addr = net.JoinHostPort(u.Hostname(), map[string]string{"http": "80", "https": "443"}[scheme])
		}
		kind := TCP
		if scheme == "https" {
			kind = HTTPS
		}
		return Endpoint{Kind: kind, Raw: raw, Addr: addr}, nil
	case "tailnet":
		if _, _, err := net.SplitHostPort(u.Host); err != nil || u.Path != "" {
			return Endpoint{}, fmt.Errorf("tailnet endpoint %q requires a host:port (host may be empty)", raw)
		}
		return Endpoint{Kind: Tailnet, Raw: raw, Addr: u.Host}, nil
	case "tailnet-serve", "login-server":
		if u.Host != "" || !strings.HasPrefix(u.Path, "/") {
			return Endpoint{}, fmt.Errorf("%s endpoint %q must contain an absolute path and no host", scheme, raw)
		}
		kind := TailnetServe
		if scheme == "login-server" {
			kind = LoginServer
		}
		return Endpoint{Kind: kind, Raw: raw, Path: URLPath(u.Path)}, nil
	case "ssh":
		return Endpoint{}, fmt.Errorf("listen endpoint %q is an ssh:// URL, which only a client can use. A server listens on its own socket, and clients reach it through ssh", raw)
	}
	return Endpoint{}, fmt.Errorf("unsupported server endpoint scheme %q", scheme)
}

// parsePipe reads \\.\pipe\NAME or npipe:////./pipe/NAME.
func parsePipe(raw string) (Endpoint, error) {
	name, ok := strings.CutPrefix(raw, `\\.\pipe\`)
	if !ok {
		u, err := url.Parse(raw)
		if err != nil || u.Host != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return Endpoint{}, fmt.Errorf("named pipe endpoint %q must not include a host, user information, a query, or a fragment", raw)
		}
		name, ok = strings.CutPrefix(u.Path, "//./pipe/")
		if !ok || name == "" {
			return Endpoint{}, fmt.Errorf(`named pipe endpoint %q must name a pipe as npipe:////./pipe/NAME`, raw)
		}
	}
	if runtime.GOOS != "windows" {
		return Endpoint{}, fmt.Errorf("named-pipe listeners are Windows-only: npipe:////./pipe/%s", strings.ReplaceAll(name, `\`, "/"))
	}
	return Endpoint{Kind: Pipe, Raw: raw, Path: `\\.\pipe\` + name}, nil
}

// IsTCP reports whether callers reach the endpoint over plain TCP, which
// cannot identify them.
func (e Endpoint) IsTCP() bool { return e.Kind == TCP }

// String is the endpoint as server status names it: a socket as a unix://
// URL, any other endpoint as it was configured.
func (e Endpoint) String() string {
	switch e.Kind {
	case Unix:
		return SocketURL(e.Path)
	case Pipe:
		return e.Path
	}
	return e.Raw
}

// SocketURL is the unix:// URL of a socket path. On Windows the path of
// C:\x is /C:/x, as in a file URL.
func SocketURL(path string) string {
	if runtime.GOOS == "windows" && strings.HasPrefix(path, `\\.\pipe\`) {
		return path
	}
	p := filepath.ToSlash(path)
	if drivePath(path) {
		p = "/" + p
	}
	return (&url.URL{Scheme: "unix", Path: p}).String()
}

// IsPath reports whether raw names a socket by its absolute path: /x, and
// on Windows also C:\x.
func IsPath(raw string) bool { return strings.HasPrefix(raw, "/") || drivePath(raw) }

// URLPath is the socket path of a unix:// URL's path. On Windows /C:/x is
// C:\x, as for a file URL.
func URLPath(p string) string {
	if strings.HasPrefix(p, "/") && drivePath(p[1:]) {
		p = p[1:]
	}
	return filepath.Clean(p)
}

// drivePath reports a Windows path that starts at a drive, such as C:\x.
func drivePath(p string) bool {
	if runtime.GOOS != "windows" || len(p) < 3 || p[1] != ':' || p[2] != '\\' && p[2] != '/' {
		return false
	}
	letter := p[0] | 0x20
	return letter >= 'a' && letter <= 'z'
}

// RuntimeRoot is the directory of the local server's socket: REX_RUNTIME_DIR,
// else rex in XDG_RUNTIME_DIR, else on macOS the Rex directory of Application
// Support, and elsewhere run below the state directory. On Linux and
// FreeBSD, as on Rex, XDG_RUNTIME_DIR counts only if it is the account's
// own directory with mode 0700; RuntimeFallback says why it did not.
func RuntimeRoot() (string, error) {
	if dir := os.Getenv("REX_RUNTIME_DIR"); dir != "" {
		return filepath.Abs(dir)
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" && filepath.IsAbs(dir) && unusableRuntimeDir(dir) == "" {
		return filepath.Join(dir, "rex"), nil
	}
	switch runtime.GOOS {
	case "darwin":
		dir, err := os.UserConfigDir()
		if err != nil {
			return "", errors.New("no XDG runtime directory available")
		}
		return filepath.Join(dir, "rex"), nil
	case "windows":
		dir, err := os.UserCacheDir() // %LocalAppData%
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, "rex"), nil
	}
	state := os.Getenv("XDG_STATE_HOME")
	if state == "" || !filepath.IsAbs(state) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", errors.New("no XDG runtime directory available")
		}
		state = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(state, "rex", "run"), nil
}

// Default is the local server's primary endpoint: server.sock in the
// runtime root, or on Windows the named pipe of this account.
func Default() (Endpoint, error) {
	if runtime.GOOS == "windows" {
		name, err := pipeName()
		if err != nil {
			return Endpoint{}, err
		}
		return Endpoint{Kind: Pipe, Raw: name, Path: name}, nil
	}
	root, err := RuntimeRoot()
	if err != nil {
		return Endpoint{}, err
	}
	path := filepath.Join(root, "server.sock")
	return Endpoint{Kind: Unix, Raw: SocketURL(path), Path: path}, nil
}
