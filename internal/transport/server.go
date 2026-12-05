// Package transport reaches a Rex server the way Rex's CLI does: over the
// local socket or named pipe, over a TCP listener, through an ssh tunnel to
// the remote server's socket, or over OpenRex's token-authenticated HTTP
// listener, and speaks rex.control.v1 to it.
package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/lockwo/openrex/internal/endpoint"
)

// UsageError is an endpoint that Rex rejects as a bad command line.
type UsageError struct{ msg string }

func (e *UsageError) Error() string { return e.msg }

func usagef(format string, a ...any) error { return &UsageError{fmt.Sprintf(format, a...)} }

// Server is where a client connects.
type Server struct {
	// Name is the endpoint as messages name it.
	Name string
	// Path is the socket or pipe path of a local endpoint.
	Path string
	// Bases are the URLs a TCP endpoint is tried at, in order. A local
	// endpoint has the single base http://rex.
	Bases []string
	// Probing is set when Bases are guesses, which errors list one by one.
	Probing bool
	// Token is OpenRex's bearer credential, sent only to its HTTP listener.
	Token string
	// Account is the account a login server is asked for, rex.as.ACCOUNT.
	Account string
	// SSH is the destination of an ssh:// endpoint.
	SSH *url.URL
	// Pipe is set for a Windows named pipe.
	Pipe bool

	once    sync.Once
	tunnel  *tunnel
	tunnErr error
	base    string // the base that answered
	client  *http.Client
}

// Local is the server at a socket or pipe path.
func Local(path string) *Server {
	pipe := runtime.GOOS == "windows" && strings.HasPrefix(path, `\\.\pipe\`)
	return &Server{Name: endpoint.SocketURL(path), Path: path, Bases: []string{"http://rex"}, Pipe: pipe}
}

// Default is the local server at the default endpoint.
func Default() (*Server, error) {
	e, err := endpoint.Default()
	if err != nil {
		return nil, err
	}
	return Local(e.Path), nil
}

// IsLabel reports whether a -S value names a host by label rather than
// giving an address: it has neither a port, a scheme nor a path.
func IsLabel(raw string) bool { return !strings.ContainsAny(raw, ":/\\@") }

// Parse reads a client endpoint as Rex's CLI does. A bare word that is no
// host's label is a host name, probed as Rex probes one.
func Parse(raw string) (*Server, error) {
	if strings.HasPrefix(raw, `\\.\pipe\`) || strings.HasPrefix(raw, "npipe:") {
		name, ok := strings.CutPrefix(raw, `\\.\pipe\`)
		if !ok {
			u, err := url.Parse(raw)
			if err != nil || u.Host != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return nil, usagef("named pipe endpoint %q must not include a host, user information, a query, or a fragment", raw)
			}
			if name, ok = strings.CutPrefix(u.Path, "//./pipe/"); !ok || name == "" {
				return nil, usagef("named pipe endpoint %q must name a pipe as npipe:////./pipe/NAME", raw)
			}
		}
		return &Server{Name: raw, Path: `\\.\pipe\` + name, Bases: []string{"http://rex"}, Pipe: true}, nil
	}
	if endpoint.IsPath(raw) {
		return Local(filepath.Clean(raw)), nil
	}
	if raw == "" {
		return nil, usagef("server endpoint is empty")
	}
	scheme, rest, hasScheme := strings.Cut(raw, "://")
	if !hasScheme {
		if _, err := url.Parse("https://" + raw); err != nil {
			return nil, usagef("parsing server endpoint %q: %v", raw, err)
		}
		if IsLabel(raw) {
			return &Server{Name: raw, Probing: true, Bases: []string{"https://" + raw, "https://" + raw + ":7297", "http://" + raw + ":7297"}}, nil
		}
		u, err := url.Parse("tcp://" + raw)
		if err != nil || u.Hostname() == "" {
			return nil, usagef("parsing server endpoint %q: invalid host", raw)
		}
		s := &Server{Name: raw, Probing: true, Bases: []string{"https://" + u.Host, "http://" + u.Host}}
		if u.User != nil {
			s.Account = u.User.Username()
		}
		return s, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, usagef("parsing server endpoint %q: %v", raw, err)
	}
	switch scheme {
	case "unix":
		if u.User != nil {
			return nil, usagef("server endpoint %q must not include user information", raw)
		}
		if u.Host != "" {
			return nil, usagef("Unix server endpoint %q must not include a host", raw)
		}
		if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
			return nil, usagef("server endpoint %q must not include a query or fragment", raw)
		}
		if !strings.HasPrefix(u.Path, "/") {
			return nil, usagef("Unix server endpoint %q must contain an absolute path", raw)
		}
		s := Local(endpoint.URLPath(u.Path))
		s.Name = raw
		return s, nil
	case "http", "https":
		if u.Hostname() == "" {
			return nil, usagef("server endpoint %q must include a host", raw)
		}
		s := &Server{Name: raw, Bases: []string{scheme + "://" + u.Host + strings.TrimSuffix(u.EscapedPath(), "/")}}
		if u.User != nil {
			s.Account = u.User.Username()
		}
		return s, nil
	case "ssh":
		if err := checkSSH(u); err != nil {
			return nil, usagef("%v", err)
		}
		return &Server{Name: raw, SSH: u}, nil
	case "tailnet", "tailnet-serve", "login-server":
		return nil, usagef("%q is a listen-only endpoint; a client cannot connect to it", raw)
	}
	_ = rest
	return nil, usagef("unsupported server endpoint scheme %q", scheme)
}

// IsLocal reports whether the server is reached over a socket or pipe of
// this machine.
func (s *Server) IsLocal() bool { return s.Path != "" }

// IsHTTP reports whether the server is reached over HTTP(S) at one known
// origin, which may be OpenRex's HTTP listener.
func (s *Server) IsHTTP() bool { return !s.IsLocal() && s.SSH == nil && !s.Probing }

// TimeoutName is the endpoint as Rex's CLI names it when reaching it times
// out: a probed endpoint by the first URL it is tried at.
func (s *Server) TimeoutName() string {
	if s.Probing {
		return s.Bases[0]
	}
	return s.Name
}

// Origin is the scheme and host of an HTTP endpoint.
func (s *Server) Origin() string {
	if len(s.Bases) == 0 {
		return ""
	}
	u, err := url.Parse(s.Bases[0])
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// Close ends an ssh tunnel the server was reached through.
func (s *Server) Close() {
	if s.tunnel != nil {
		s.tunnel.close()
	}
}

// httpClient dials the endpoint: the socket or pipe for a local endpoint,
// the tunnel's socket or a stdio session for ssh, and TCP otherwise.
func (s *Server) httpClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	t := &http.Transport{Proxy: nil, ForceAttemptHTTP2: false}
	path, pipe := s.Path, s.Pipe
	if s.tunnel != nil {
		path = s.tunnel.local
	}
	switch {
	case s.tunnel != nil && s.tunnel.stdio != nil:
		t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return s.tunnel.dialStdio(ctx) }
	case pipe:
		t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return dialPipe(ctx, path) }
	case path != "":
		t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}
	}
	s.client = &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return s.client
}

// ErrNotRunning is a local endpoint where no server listens.
type ErrNotRunning struct {
	Path string
	Err  error
}

func (e *ErrNotRunning) Error() string { return e.Err.Error() }
func (e *ErrNotRunning) Unwrap() error { return e.Err }

// ConnectError is a server that could not be reached, worded as Rex's CLI
// words it.
type ConnectError struct {
	Name string
	Err  error
}

func (e *ConnectError) Error() string {
	if e.Name == "" {
		return "connecting to Rex server: " + e.Err.Error()
	}
	return "connecting to Rex server " + e.Name + ": " + e.Err.Error()
}
func (e *ConnectError) Unwrap() error { return e.Err }

// RefusedError is a server, login server or proxy that answered the
// WebSocket upgrade with a refusal Rex's CLI reports on its own: 403, or a
// gateway that could not reach the server behind it.
type RefusedError struct {
	Name    string
	Status  string // as "403 Forbidden"
	Code    int
	Message string
}

func (e *RefusedError) Error() string {
	if e.Code == http.StatusForbidden {
		return "server refused the connection: " + e.Message
	}
	msg := "the login server or proxy at " + e.Name + " could not reach the Rex server behind it"
	if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg + " (" + e.Status + ")"
}

// handshakeError words a WebSocket upgrade the server answered without
// switching protocols, as Rex's CLI does: a refusal or gateway failure on
// its own, or else the status and the server's message.
func (s *Server) handshakeError(resp *http.Response, err error) error {
	if resp == nil || resp.StatusCode == http.StatusSwitchingProtocols {
		return err
	}
	b, _ := io.ReadAll(resp.Body)
	msg := strings.TrimSpace(string(b))
	var body struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(b, &body) == nil && body.Error != "" {
		msg = body.Error
	}
	switch resp.StatusCode {
	case http.StatusForbidden, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return &RefusedError{Name: s.Name, Status: resp.Status, Code: resp.StatusCode, Message: msg}
	}
	if msg == "" {
		return fmt.Errorf("server returned %s", resp.Status)
	}
	return fmt.Errorf("server returned %s: %s", resp.Status, msg)
}

// dialWS opens a WebSocket to path with protocol, trying each base in turn
// for a probed endpoint.
func (s *Server) dialWS(ctx context.Context, path, protocol string) (*websocket.Conn, error) {
	if s.SSH != nil {
		s.once.Do(func() { s.tunnel, s.tunnErr = openTunnel(ctx, s.SSH) })
		if s.tunnErr != nil {
			return nil, reportSSH(s.Name, s.tunnErr)
		}
		s.Bases = []string{"http://rex"}
	}
	protocols := []string{protocol}
	if s.Account != "" {
		protocols = append(protocols, "rex.as."+s.Account)
	}
	header := http.Header{}
	if s.Token != "" {
		header.Set("Authorization", "Bearer "+s.Token)
	}
	dial := func(ctx context.Context, base string) (*websocket.Conn, *http.Response, error) {
		return websocket.Dial(ctx, "ws"+strings.TrimPrefix(base, "http")+path, &websocket.DialOptions{
			HTTPClient:      s.httpClient(),
			HTTPHeader:      header,
			Subprotocols:    protocols,
			CompressionMode: websocket.CompressionNoContextTakeover,
		})
	}
	if s.Probing && s.base == "" && len(s.Bases) > 1 {
		return s.probe(ctx, dial)
	}
	bases := s.Bases
	if s.base != "" {
		bases = []string{s.base}
	}
	var failures []string
	var last error
	for _, base := range bases {
	retry:
		ws, resp, err := dial(ctx, base)
		if err == nil {
			s.base = base
			return ws, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// A dial-stdio session that ended before it answered says why.
		if s.tunnel != nil {
			if f := s.tunnel.failure(); f != nil {
				return nil, reportSSH(s.Name, s.tunnel.route.stdioError(f))
			}
			if again, recoveryErr := s.tunnel.recoverForward(ctx, err); recoveryErr != nil {
				return nil, reportSSH(s.Name, recoveryErr)
			} else if again {
				s.client.CloseIdleConnections()
				s.client = nil
				goto retry
			}
		}
		err = s.handshakeError(resp, err)
		var refused *RefusedError
		if errors.As(err, &refused) {
			return nil, err
		}
		last = err
		failures = append(failures, "probing "+base+": connecting to API control: "+err.Error())
	}
	if s.IsLocal() && s.tunnel == nil && missing(last) {
		return nil, &ErrNotRunning{s.Path, last}
	}
	if s.Probing {
		return nil, &ConnectError{"", errors.New(strings.Join(failures, "\n"))}
	}
	return nil, &ConnectError{s.Name, fmt.Errorf("connecting to API control: %w", last)}
}

// probeDelay is how long Rex's CLI lets a group of probed bases run before
// it starts the next group as well.
const probeDelay = 300 * time.Millisecond

// probe reaches a probed endpoint as Rex's CLI does. It dials the bases in
// groups, a base joining the one before it when both use the same scheme,
// so a label's https ports start together and its http port after them.
// A group starts when every base of the group before it has failed or
// probeDelay after that group started, whichever is first, so a slow name
// lookup or a dead address costs one wait rather than one per base. The
// results count in the order of the bases: the first base that answers
// wins, and the failures list every base in turn.
func (s *Server) probe(ctx context.Context, dial func(context.Context, string) (*websocket.Conn, *http.Response, error)) (*websocket.Conn, error) {
	type result struct {
		ws  *websocket.Conn
		err error
	}
	bases := s.Bases
	s.httpClient() // the dials share it
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make([]chan result, len(bases))
	for i := range results {
		results[i] = make(chan result, 1)
	}
	// Once the probe has its outcome, a base that answers later is closed.
	var mu sync.Mutex
	finished := false
	deliver := func(i int, r result) {
		mu.Lock()
		defer mu.Unlock()
		if finished {
			if r.ws != nil {
				r.ws.CloseNow()
			}
			return
		}
		results[i] <- r
	}
	defer func() {
		mu.Lock()
		finished = true
		mu.Unlock()
		for _, c := range results {
			select {
			case r := <-c:
				if r.ws != nil {
					r.ws.CloseNow()
				}
			default:
			}
		}
	}()
	scheme := func(base string) string { sc, _, _ := strings.Cut(base, "://"); return sc }
	go func() {
		for i := 0; i < len(bases); {
			j := i + 1
			for j < len(bases) && scheme(bases[j]) == scheme(bases[j-1]) {
				j++
			}
			failed := make(chan struct{})
			var left atomic.Int32
			left.Store(int32(j - i))
			for k := i; k < j; k++ {
				go func() {
					ws, resp, err := dial(pctx, bases[k])
					if err != nil {
						err = s.handshakeError(resp, err)
						if left.Add(-1) == 0 {
							close(failed)
						}
					}
					deliver(k, result{ws, err})
				}()
			}
			if i = j; i == len(bases) {
				return
			}
			t := time.NewTimer(probeDelay)
			select {
			case <-t.C:
			case <-failed:
			case <-pctx.Done():
			}
			t.Stop()
			if pctx.Err() != nil {
				return
			}
		}
	}()
	var failures []string
	for i, base := range bases {
		var r result
		select {
		case r = <-results[i]:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if r.err == nil {
			s.base = base
			return r.ws, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var refused *RefusedError
		if errors.As(r.err, &refused) {
			return nil, r.err
		}
		failures = append(failures, "probing "+base+": connecting to API control: "+r.err.Error())
	}
	return nil, &ConnectError{"", errors.New(strings.Join(failures, "\n"))}
}

// missing reports whether a dial failed because nothing listens there.
func missing(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED)
}

// Listening reports whether something accepts connections at a local
// endpoint.
func (s *Server) Listening() bool {
	var c net.Conn
	var err error
	if s.Pipe {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		c, err = dialPipe(ctx, s.Path)
	} else {
		c, err = net.DialTimeout("unix", s.Path, time.Second)
	}
	if err != nil {
		return false
	}
	c.Close()
	return true
}
