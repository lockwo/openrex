package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	rtunnel "github.com/lockwo/openrex/internal/rextypes/tunnel"
	"github.com/lockwo/openrex/internal/streamrelay"
)

// Tunnel blocks relay connections over rex.data.bytes.v1 streams. A dial
// tunnel connects to its target for every stream its owner opens, as ssh
// -L does. A listen tunnel accepts connections and asks its owner, with a
// connection_requested event, to open a stream for each, as ssh -R does.

type tunnelInfo struct {
	Flavor        string `json:"flavor"`
	Target        string `json:"target,omitempty"`
	Address       string `json:"address,omitempty"`
	RequestedPath string `json:"requested_path,omitempty"`
	SSHAgent      bool   `json:"ssh_agent,omitempty"`
	ClientAddress string `json:"client_address,omitempty"`
	ClientTarget  string `json:"client_target,omitempty"`
	LastOwner     string `json:"last_owner,omitempty"`
	Connections   int    `json:"connections"`
}

type connRequest struct {
	Ref    string `json:"ref"`
	Peer   string `json:"peer"`
	Client string `json:"client"`
}

type pendingConn struct {
	conn   net.Conn
	client string
	timer  *time.Timer
}

type tunnel struct {
	network string // the dial target's network: tcp or unix
	owner   func() string
	notify  func(string, any)
	ctx     context.Context
	cancel  context.CancelFunc
	ln      net.Listener
	socket  string // the Unix socket to remove on close
	session string // the session whose agent this is, for ssh_agent
	block   string
	mu      sync.Mutex
	info_   tunnelInfo
	pending map[string]*pendingConn
}

// tunnelPath resolves a path option: absolute, or ~ or ~/ for the home
// directory of the account the server runs as.
func tunnelPath(p string) (string, error) {
	if strings.IndexByte(p, 0) >= 0 {
		return "", errors.New("path: the path contains a zero byte")
	}
	switch {
	case p == "~":
		return accountHome(), nil
	case strings.HasPrefix(p, "~/"):
		return filepath.Join(accountHome(), p[2:]), nil
	case filepath.IsAbs(p):
		return filepath.Clean(p), nil
	}
	return "", fmt.Errorf("path: %q is not an absolute path and does not start with ~/", p)
}

// accountHome is the home directory of the account the server runs as,
// from the user database rather than $HOME, as Rex's tunnels take it.
func accountHome() string {
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		return u.HomeDir
	}
	return homeDir()
}

// decodeTunnelOptions reads a flavor's options strictly. A value of the
// wrong type is the caller's mistake; any other decoding failure, such as
// an unknown field, Rex reports as internal.
func decodeTunnelOptions(raw json.RawMessage, o any) error {
	if len(bytes.TrimSpace(raw)) == 0 || string(raw) == "null" {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	err := d.Decode(o)
	var te *json.UnmarshalTypeError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &te):
		return &fault{400, "decoding flavor options: " + err.Error()}
	}
	return &codedFault{500, "internal", "decoding flavor options: " + err.Error()}
}

// clientEnd checks the client's end of a tunnel, which the server only
// records.
func clientEnd(name, v string) error {
	if len(v) > 255 {
		return &fault{400, fmt.Sprintf("%s is %d bytes, longer than 255", name, len(v))}
	}
	return nil
}

func newTunnel(flavor, session, block string, raw json.RawMessage, owner func() string, notify func(string, any)) (*tunnel, error) {
	ctx, cancel := context.WithCancel(context.Background())
	t := &tunnel{owner: owner, notify: notify, ctx: ctx, cancel: cancel, pending: map[string]*pendingConn{}, session: session, block: block}
	t.info_.Flavor = flavor
	var err error
	if flavor == "dial" {
		var o rtunnel.DialOptions
		if err = decodeTunnelOptions(raw, &o); err == nil {
			if err = clientEnd("client_address", o.ClientAddress); err == nil {
				t.info_.ClientAddress = o.ClientAddress
				err = t.dialOptions(o)
			}
		}
	} else {
		var o rtunnel.ListenOptions
		if err = decodeTunnelOptions(raw, &o); err == nil {
			if err = clientEnd("client_target", o.ClientTarget); err == nil {
				t.info_.ClientTarget = o.ClientTarget
				err = t.listen(o)
			}
		}
	}
	if err != nil {
		cancel()
		return nil, err
	}
	return t, nil
}

func (t *tunnel) dialOptions(o rtunnel.DialOptions) error {
	switch {
	case o.Path != "" && (o.Host != "" || o.Port != 0):
		return errors.New("give either path or host and port, not both")
	case o.Path != "":
		p, err := tunnelPath(o.Path)
		if err != nil {
			return err
		}
		if err := streamrelay.CheckSocketPath(p); err != nil {
			return listenFailure(err)
		}
		t.network, t.info_.Target, t.info_.RequestedPath = "unix", p, o.Path
	case o.Host == "":
		return errors.New("streamrelay: dialer needs a host or a path")
	case o.Port == 0:
		return errors.New("streamrelay: dialer needs a port")
	default:
		t.network, t.info_.Target = "tcp", net.JoinHostPort(o.Host, strconv.Itoa(int(o.Port)))
	}
	return nil
}

// listenFailure reports a failed listen as Rex does: an address in use is
// a conflict, one the server may not or cannot use is the caller's
// mistake, and anything else is the server's.
func listenFailure(err error) error {
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		return &fault{409, "conflict: " + err.Error()}
	case errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.EADDRNOTAVAIL), errors.Is(err, syscall.ENOTDIR),
		errors.Is(err, streamrelay.ErrNotSocket), errors.Is(err, streamrelay.ErrTooLong):
		return &fault{400, err.Error()}
	}
	return &codedFault{500, "internal", err.Error()}
}

// heldSockets are the socket paths this server's tunnels listen on. A path
// one of them holds is in use without dialing it, which its tunnel would
// take for a connection.
var heldSockets = struct {
	sync.Mutex
	paths map[string]bool
}{paths: map[string]bool{}}

func holdSocket(p string) bool {
	heldSockets.Lock()
	defer heldSockets.Unlock()
	if heldSockets.paths[p] {
		return false
	}
	heldSockets.paths[p] = true
	return true
}

func releaseSocket(p string) {
	heldSockets.Lock()
	defer heldSockets.Unlock()
	delete(heldSockets.paths, p)
}

// listenUnix listens on the socket p for a tunnel, which releases p when
// it closes.
func listenUnix(p string) (net.Listener, error) {
	if err := streamrelay.CheckSocketPath(p); err != nil {
		return nil, listenFailure(err)
	}
	if !holdSocket(p) {
		return nil, listenFailure(streamrelay.InUse(p))
	}
	ln, err := streamrelay.ListenUnix(p)
	if err != nil {
		releaseSocket(p)
		return nil, listenFailure(err)
	}
	return ln, nil
}

func (t *tunnel) listen(o rtunnel.ListenOptions) error {
	if o.SSHAgent {
		if o.Path != "" || o.Address != "" || o.Port != 0 {
			return errors.New("ssh_agent chooses where the tunnel listens, so give no path, address or port")
		}
		p := forwardAgentPath(t.session)
		if p == "" {
			return &fault{501, "this server cannot forward SSH agents"}
		}
		// A session has one forwarded agent: a client replaces the one it
		// has by closing its block first.
		ln, err := listenUnix(p)
		if err != nil {
			return err
		}
		t.ln, t.socket, t.info_.Address, t.info_.SSHAgent = ln, p, p, true
		forwardAgentUp(t.session, t)
		go t.accept()
		return nil
	}
	if o.Path != "" {
		if o.Address != "" || o.Port != 0 {
			return errors.New("give either path or address and port, not both")
		}
		p, err := tunnelPath(o.Path)
		if err != nil {
			return err
		}
		ln, err := listenUnix(p)
		if err != nil {
			return err
		}
		t.ln, t.socket, t.info_.Address, t.info_.RequestedPath = ln, p, p, o.Path
	} else {
		host := o.Address
		if host == "" {
			host = "127.0.0.1"
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return errors.New("listen address: " + err.Error())
		}
		if addr.Zone() != "" {
			return fmt.Errorf("listen address %q has a zone", host)
		}
		ln, err := streamrelay.ListenTCP(netip.AddrPortFrom(addr, o.Port).String())
		if err != nil {
			return listenFailure(err)
		}
		t.ln, t.info_.Address = ln, ln.Addr().String()
	}
	go t.accept()
	return nil
}

func newConnRef() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "conn:" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])
}

func (t *tunnel) accept() {
	for {
		c, err := t.ln.Accept()
		if err != nil {
			if t.ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		// An orphaned tunnel keeps its address but ends every connection.
		owner := t.owner()
		if owner == "" {
			c.Close()
			continue
		}
		ref := newConnRef()
		peer := ""
		if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
			peer = a.String()
		}
		p := &pendingConn{conn: c, client: owner}
		t.mu.Lock()
		if t.ctx.Err() != nil {
			t.mu.Unlock()
			c.Close()
			return
		}
		t.pending[ref] = p
		p.timer = time.AfterFunc(transferTTL, func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.pending[ref] == p {
				delete(t.pending, ref)
				p.conn.Close()
			}
		})
		t.mu.Unlock()
		t.notify("connection_requested", connRequest{ref, peer, owner})
	}
}

// owned records the tunnel's latest owner, which info keeps reporting
// after the owner leaves.
func (t *tunnel) owned(owner string) {
	if owner == "" {
		return
	}
	t.mu.Lock()
	t.info_.LastOwner = owner
	t.mu.Unlock()
}

func (t *tunnel) info() tunnelInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.info_
}

func (t *tunnel) close() {
	t.cancel()
	t.mu.Lock()
	for ref, p := range t.pending {
		p.timer.Stop()
		p.conn.Close()
		delete(t.pending, ref)
	}
	t.mu.Unlock()
	if t.ln != nil {
		t.ln.Close()
	}
	if t.socket != "" {
		if !t.info_.SSHAgent || forwardAgentDown(t.session, t) {
			_ = os.Remove(t.socket)
		}
		releaseSocket(t.socket)
	}
}

func (t *tunnel) serve(ctx context.Context, client, ref string, bc ByteConn) error {
	var nc net.Conn
	if t.info_.Flavor == "dial" {
		if !strings.HasPrefix(ref, "conn:") || ref == "conn:" || t.owner() != client {
			return errStreamUnavailable
		}
		var err error
		nc, err = (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, t.network, t.info_.Target)
		if err != nil {
			return errStreamCanceled
		}
	} else {
		t.mu.Lock()
		p := t.pending[ref]
		if p != nil && p.client == client {
			delete(t.pending, ref)
			p.timer.Stop()
		}
		t.mu.Unlock()
		if p == nil || p.client != client {
			return errStreamUnavailable
		}
		nc = p.conn
	}
	return t.relay(ctx, nc, bc)
}

func (t *tunnel) relay(ctx context.Context, nc net.Conn, bc ByteConn) error {
	t.mu.Lock()
	t.info_.Connections++
	t.mu.Unlock()
	defer func() {
		nc.Close()
		t.mu.Lock()
		t.info_.Connections--
		t.mu.Unlock()
	}()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(t.ctx, cancel)
	defer stop()
	errs := make(chan error, 2)
	go func() {
		_, err := io.Copy(chunks{bc}, nc)
		if err == nil {
			err = bc.CloseWrite()
		}
		errs <- err
	}()
	go func() {
		_, err := io.Copy(nc, bc)
		if err == nil {
			if cw, ok := nc.(interface{ CloseWrite() error }); ok {
				err = cw.CloseWrite()
			}
		}
		errs <- err
	}()
	for range 2 {
		select {
		case err := <-errs:
			if err != nil {
				return errStreamCanceled
			}
		case <-ctx.Done():
			return errStreamCanceled
		}
	}
	return nil
}
