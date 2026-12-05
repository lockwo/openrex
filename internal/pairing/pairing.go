// Package pairing lets a new device pair with the server, as Rex's
// server.pairing methods do.
//
// The server waits for devices on a tunnel: a WireGuard tunnel relayed
// through Superlogical's DERP relays, which the tunnel package runs. The
// owner opens a window, which yields a link holding the tunnel's address
// and a one-time token. A device with the link dials the tunnel with a node
// key of its own and asks to pair at /pair with the token. The server
// shows a six-digit code to the device and in its pairing status. Once the
// owner has checked that both show the same code and confirms, the device
// is paired: from then on the tunnel lets it in by its node key alone and
// it reaches the server's API through it. Removing the device from the
// list revokes it.
package pairing

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lockwo/openrex/internal/pairing/relaylist"
	"github.com/lockwo/openrex/internal/pairing/tunnel"
	"github.com/lockwo/openrex/internal/privatefs"
	"go4.org/mem"
	"tailscale.com/types/key"
)

const (
	// WindowLength is how long a link lets a device ask to pair.
	WindowLength = 5 * time.Minute
	// Path is where a device asks to pair, on the tunnel's HTTP port.
	Path = "/pair"

	requestLimit = 0x1000
	nameLimit    = 64
	listFile     = "devices.json"
	idPrefix     = "nodekey:"
	// pollLength is how long a device's GET waits for the owner's answer.
	pollLength = 25 * time.Second
	// abandonAfter is how long a waiting device may go without a request
	// before the server stops waiting for it.
	abandonAfter = 15 * time.Second
	startTimeout = time.Minute
	retryFirst   = 15 * time.Second
	retryLast    = 5 * time.Minute
)

// Error carries the status a control method fails with.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string   { return e.Msg }
func (e *Error) StatusCode() int { return e.Code }

// Status is the pairing member of server.status and of every
// server.pairing result.
type Status struct {
	State     string         `json:"state"`
	Error     string         `json:"error,omitempty"`
	OpenUntil string         `json:"open_until,omitempty"`
	Request   *RequestStatus `json:"request,omitempty"`
	Devices   []DeviceStatus `json:"devices,omitempty"`
}

// RequestStatus is the device waiting for the owner's answer.
type RequestStatus struct {
	DeviceID    string `json:"device_id"`
	Name        string `json:"name,omitempty"`
	Code        string `json:"code"`
	RequestedAt string `json:"requested_at"`
}

// DeviceStatus is one paired device.
type DeviceStatus struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	PairedAt  string `json:"paired_at,omitempty"`
	Connected bool   `json:"connected,omitempty"`
}

// Device is a paired device as the device list keeps it.
type Device struct {
	Key      key.NodePublic
	Name     string
	PairedAt time.Time
}

// ID is how the pairing status and methods name the device.
func (d Device) ID() string { return d.Key.String() }

// Display is the name a device's principal shows.
func (d Device) Display() string {
	if d.Name == "" {
		return "paired device"
	}
	return d.Name
}

// shortID is how the log names a device.
func shortID(k key.NodePublic) string {
	raw := k.Raw32()
	return base64.StdEncoding.EncodeToString(raw[:])[:5]
}

// node is the tunnel, as the controller uses it.
type node interface {
	Start(context.Context) error
	Address() tunnel.Address
	Listener() net.Listener
	DisconnectDevice(key.NodePublic)
	Close() error
}

type waiter struct {
	key        key.NodePublic
	name, code string
	at         time.Time
	polls      int
	abandon    *time.Timer
}

type window struct {
	token, name string
	until       time.Time
	timer       *time.Timer
	refused     map[key.NodePublic]bool
	waiting     *waiter
}

// Controller holds the pairing window, the paired devices and the tunnel.
type Controller struct {
	dir      string
	log      *slog.Logger
	hostname func() (string, error)
	now      func() time.Time
	newNode  func(allow func(key.NodePublic) bool) node

	// startMu serializes bringing the tunnel up and down.
	startMu sync.Mutex

	mu       sync.Mutex
	api      http.Handler
	tun      node
	srv      *http.Server
	startErr string
	loaded   bool
	loadErr  error
	devices  []Device
	window   *window
	changed  chan struct{}
	admitted map[key.NodePublic]bool
	conns    map[key.NodePublic]map[*deviceConn]struct{}
	retry    *time.Timer
	closed   bool
	browser  bool
	// lingerUntil is when a tunnel whose window the owner closed may go
	// offline.
	lingerUntil time.Time
	uses        map[key.NodePublic]map[*use]struct{}
}

// Options set up a Controller.
type Options struct {
	// UserAgent names the server to the relay list's host.
	UserAgent string
	// RelayList is the URL of the relay list. Empty means Superlogical's,
	// as on Rex.
	RelayList string
	// Browser lets a browser pair over the HTTP listener, OpenRex's own
	// addition: see ServeBrowserExchange.
	Browser bool
}

// New keeps the device list and the tunnel's state in dir, a private
// directory below the server's state directory.
func New(dir string, log *slog.Logger, o Options) *Controller {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	c := &Controller{dir: dir, log: log, hostname: os.Hostname, now: time.Now, changed: make(chan struct{}), browser: o.Browser,
		admitted: map[key.NodePublic]bool{}, conns: map[key.NodePublic]map[*deviceConn]struct{}{}, uses: map[key.NodePublic]map[*use]struct{}{}}
	source := relaylist.NewSource(dir, o.UserAgent)
	if o.RelayList != "" {
		source.URL = o.RelayList
	}
	c.newNode = func(allow func(key.NodePublic) bool) node {
		return tunnel.NewNode(tunnel.Config{Dir: dir, Source: source, Allow: allow, Log: log})
	}
	return c
}

// UseAPI sets what serves a paired device's requests. Its requests carry
// the device, for DeviceFrom.
func (c *Controller) UseAPI(h http.Handler) {
	c.mu.Lock()
	c.api = h
	c.mu.Unlock()
}

// ParseDeviceID checks a device_id argument and returns its key. Rex
// accepts either case of hex digit.
func ParseDeviceID(s string) (key.NodePublic, error) {
	if s == "" {
		return key.NodePublic{}, &Error{400, "device_id is required"}
	}
	hexPart, ok := strings.CutPrefix(s, idPrefix)
	b, err := hex.DecodeString(hexPart)
	if !ok || err != nil || len(b) != 32 {
		return key.NodePublic{}, &Error{400, `device_id is not a device ID. A device ID is "nodekey:" followed by 64 hex digits, as the pairing status shows it`}
	}
	return key.NodePublicFromRaw32(mem.B(b)), nil
}

// CleanName turns each run of white space into one space, drops other
// control characters and cuts a name to 64 bytes without splitting a
// character.
func CleanName(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			space = true
			continue
		case unicode.IsControl(r) || r == utf8.RuneError:
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	out := b.String()
	for len(out) > nameLimit {
		_, size := utf8.DecodeLastRuneInString(out)
		out = out[:len(out)-size]
	}
	return strings.TrimRight(out, " ")
}

func newCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// deviceFile is the device list as devices.json keeps it.
type deviceFile struct {
	Devices []deviceEntry `json:"devices"`
}

type deviceEntry struct {
	Key      key.NodePublic `json:"key"`
	Name     string         `json:"name,omitempty"`
	PairedAt string         `json:"paired_at,omitempty"`
}

// loadLocked reads the device list once. The caller holds c.mu.
func (c *Controller) loadLocked() error {
	if c.loaded {
		return c.loadErr
	}
	c.loaded = true
	path := filepath.Join(c.dir, listFile)
	f, err := privatefs.OpenFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		c.loadErr = fmt.Errorf("reading the paired device list: %w", err)
		return c.loadErr
	}
	defer f.Close()
	var list deviceFile
	err = json.NewDecoder(f).Decode(&list)
	var devices []Device
	for _, e := range list.Devices {
		if e.Key.IsZero() || slices.ContainsFunc(devices, func(d Device) bool { return d.Key == e.Key }) {
			err = errors.New("bad key")
			break
		}
		d := Device{Key: e.Key, Name: CleanName(e.Name)}
		if e.PairedAt != "" {
			t, perr := time.Parse(time.RFC3339, e.PairedAt)
			if perr != nil {
				err = perr
				break
			}
			d.PairedAt = t
		}
		devices = append(devices, d)
	}
	if err != nil {
		c.loadErr = fmt.Errorf("the paired device list %s is not valid (it may have been written by a different version of OpenRex)", path)
		return c.loadErr
	}
	c.devices = devices
	return nil
}

// saveLocked replaces the device list. The caller holds c.mu.
func (c *Controller) saveLocked(devices []Device) error {
	err := func() error {
		if err := privatefs.EnsureDir(c.dir); err != nil {
			return err
		}
		list := deviceFile{Devices: []deviceEntry{}}
		for _, d := range devices {
			e := deviceEntry{Key: d.Key, Name: d.Name}
			if !d.PairedAt.IsZero() {
				e.PairedAt = d.PairedAt.UTC().Format(time.RFC3339)
			}
			list.Devices = append(list.Devices, e)
		}
		b, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			return err
		}
		tmp, err := privatefs.CreateTemp(c.dir, ".devices-*.tmp")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		_, err = tmp.Write(b)
		if err == nil {
			err = tmp.Sync()
		}
		if e := tmp.Close(); err == nil {
			err = e
		}
		if err != nil {
			return err
		}
		return os.Rename(tmp.Name(), filepath.Join(c.dir, listFile))
	}()
	if err != nil {
		return &Error{409, "saving the paired device list: " + err.Error()}
	}
	return nil
}

func (c *Controller) deviceLocked(k key.NodePublic) (Device, bool) {
	for _, d := range c.devices {
		if d.Key == k {
			return d, true
		}
	}
	return Device{}, false
}

// signalLocked wakes every device waiting for a change.
func (c *Controller) signalLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

// windowLocked returns the open window, closing one whose time is up.
func (c *Controller) windowLocked() *window {
	if w := c.window; w != nil && !c.now().Before(w.until) {
		c.closeWindowLocked()
	}
	return c.window
}

// closeWindowLocked ends the window, as endWindowLocked does, and takes
// the tunnel offline if it is now idle.
func (c *Controller) closeWindowLocked() {
	c.endWindowLocked()
	c.stopIfIdleLocked()
}

// endWindowLocked ends the window: a waiting device is dropped, and each
// device that came in to pair and wasn't paired is put out of the tunnel.
func (c *Controller) endWindowLocked() {
	w := c.window
	if w == nil {
		return
	}
	c.window = nil
	w.timer.Stop()
	if w.waiting != nil {
		w.waiting.abandon.Stop()
	}
	c.signalLocked()
	for k := range c.admitted {
		delete(c.admitted, k)
		if _, paired := c.deviceLocked(k); paired {
			continue
		}
		if c.tun != nil {
			c.tun.DisconnectDevice(k)
		}
		c.closeConnsLocked(k)
		c.log.Info(fmt.Sprintf("pairing: disconnected [%s], which came in to pair and was not allowed", shortID(k)))
	}
}

// allow reports whether device k may come through the tunnel: a paired
// device always may, and any device the open window hasn't turned away.
func (c *Controller) allow(k key.NodePublic) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.deviceLocked(k); ok {
		return true
	}
	if w := c.windowLocked(); w == nil || w.refused[k] {
		return false
	}
	c.admitted[k] = true
	return true
}

func (c *Controller) statusLocked() Status {
	st := Status{State: "off"}
	if err := c.loadLocked(); err != nil {
		st.Error = err.Error()
	} else if c.startErr != "" {
		st.Error = c.startErr
	}
	if c.tun != nil {
		st.State = "on"
	}
	if w := c.windowLocked(); w != nil {
		st.OpenUntil = stamp(w.until)
		if r := w.waiting; r != nil {
			st.Request = &RequestStatus{DeviceID: r.key.String(), Name: r.name, Code: r.code, RequestedAt: stamp(r.at)}
		}
	}
	for _, d := range c.devices {
		ds := DeviceStatus{ID: d.ID(), Name: d.Name, Connected: len(c.conns[d.Key])+len(c.uses[d.Key]) > 0}
		if !d.PairedAt.IsZero() {
			ds.PairedAt = d.PairedAt.UTC().Format(time.RFC3339)
		}
		st.Devices = append(st.Devices, ds)
	}
	return st
}

// Status reports whether devices can reach the server, the device waiting
// for an answer and the paired devices.
func (c *Controller) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.statusLocked()
}

func (c *Controller) usable() error {
	if c.closed {
		return &Error{409, "the server is shutting down"}
	}
	return nil
}

// start brings the tunnel up unless it is up already.
func (c *Controller) start(ctx context.Context) error {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return &Error{409, "the server is shutting down"}
	}
	if c.tun != nil {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()
	n := c.newNode(c.allow)
	err := n.Start(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil && c.closed {
		err = errors.New("the server is shutting down")
	}
	if err != nil {
		n.Close()
		c.startErr = "pairing: starting the tunnel: " + err.Error()
		return &Error{409, c.startErr}
	}
	c.startErr = ""
	c.tun = n
	srv := &http.Server{Handler: http.HandlerFunc(c.serveTunnel), ConnContext: connContext,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10,
		ErrorLog: slog.NewLogLogger(c.log.Handler(), slog.LevelDebug)}
	c.srv = srv
	go func() {
		if err := srv.Serve(&trackedListener{Listener: n.Listener(), c: c}); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			c.log.Warn("pairing: serving the tunnel failed", "error", err)
		}
	}()
	c.log.Info("pairing: the tunnel is up", "devices", len(c.devices))
	return nil
}

// stopIfIdleLocked takes the tunnel offline when no window is open and no
// device is paired.
func (c *Controller) stopIfIdleLocked() {
	if c.tun == nil || c.window != nil || len(c.devices) > 0 || c.now().Before(c.lingerUntil) {
		return
	}
	c.log.Info("pairing: no device is paired, so the tunnel is going offline")
	c.stopLocked()
}

func (c *Controller) stopLocked() {
	tun, srv := c.tun, c.srv
	c.tun, c.srv = nil, nil
	c.admitted = map[key.NodePublic]bool{}
	for k := range c.conns {
		c.closeConnsLocked(k)
	}
	if tun == nil {
		return
	}
	go func() {
		srv.Close()
		tun.Close()
	}()
}

// Resume brings the tunnel up when devices are paired, as the server
// starts, and keeps trying while it can't.
func (c *Controller) Resume() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loadLocked() != nil || len(c.devices) == 0 {
		return
	}
	c.retryLocked(0)
}

func (c *Controller) retryLocked(wait time.Duration) {
	if c.closed || c.retry != nil {
		return
	}
	c.retry = time.AfterFunc(wait, func() {
		ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
		err := c.start(ctx)
		cancel()
		c.mu.Lock()
		defer c.mu.Unlock()
		c.retry = nil
		if err != nil && c.tun == nil && len(c.devices) > 0 {
			c.log.Warn(err.Error())
			c.retryLocked(min(max(2*wait, retryFirst), retryLast))
		}
	})
}

// Open starts a window for one new device and returns its link, bringing
// the tunnel up first. An earlier link stops working, and a device waiting
// on it is dropped.
func (c *Controller) Open(ctx context.Context, name string) (string, Status, error) {
	// As on Rex, the default is the host name up to its first dot, so a
	// Mac's "MacBook-Pro.local" is "MacBook-Pro". A name given is kept
	// whole.
	if name == "" {
		if host, err := c.hostname(); err == nil {
			name, _, _ = strings.Cut(host, ".")
		}
	}
	name = CleanName(name)
	c.mu.Lock()
	err := c.usable()
	if err == nil {
		if err = c.loadLocked(); err != nil {
			err = &Error{409, err.Error()}
		}
	}
	c.mu.Unlock()
	if err != nil {
		return "", Status{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	if err := c.start(ctx); err != nil {
		return "", Status{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tun == nil {
		return "", Status{}, &Error{409, "pairing: the tunnel went offline"}
	}
	addr := c.tun.Address()
	// The earlier window ends as if it closed: the devices that came in
	// on it and weren't paired are put out of the tunnel.
	c.endWindowLocked()
	var b [16]byte
	_, _ = rand.Read(b[:])
	w := &window{token: base64.RawURLEncoding.EncodeToString(b[:]), name: name, until: c.now().Add(WindowLength), refused: map[key.NodePublic]bool{}}
	w.timer = time.AfterFunc(WindowLength, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.window == w {
			c.closeWindowLocked()
		}
	})
	c.window = w
	c.signalLocked()
	return Link{Address: addr, Name: name, Token: w.token}.String(), c.statusLocked(), nil
}

// Close ends the window. Paired devices stay paired. As on Rex, a tunnel
// with no device stays up until the window would have ended.
func (c *Controller) Close() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	if w := c.window; w != nil && c.tun != nil {
		c.lingerUntil = w.until
		time.AfterFunc(w.until.Sub(c.now()), func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.stopIfIdleLocked()
		})
	}
	c.closeWindowLocked()
	return c.statusLocked()
}

func (c *Controller) waitingLocked(raw string) (*waiter, error) {
	k, err := ParseDeviceID(raw)
	if err != nil {
		return nil, err
	}
	if w := c.windowLocked(); w != nil && w.waiting != nil && w.waiting.key == k {
		return w.waiting, nil
	}
	return nil, &Error{404, "no device with that ID is waiting to pair"}
}

// Confirm pairs the waiting device and closes the window.
func (c *Controller) Confirm(raw string) (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.usable(); err != nil {
		return Status{}, err
	}
	r, err := c.waitingLocked(raw)
	if err != nil {
		return Status{}, err
	}
	if err := c.loadLocked(); err != nil {
		return Status{}, &Error{409, err.Error()}
	}
	d := Device{Key: r.key, Name: r.name, PairedAt: c.now().UTC().Truncate(time.Second)}
	devices := slices.DeleteFunc(slices.Clone(c.devices), func(o Device) bool { return o.Key == r.key })
	devices = append(devices, d)
	if err := c.saveLocked(devices); err != nil {
		return Status{}, err
	}
	c.devices = devices
	c.log.Info(fmt.Sprintf("pairing: paired [%s] (%q)", shortID(r.key), r.name))
	c.closeWindowLocked()
	return c.statusLocked(), nil
}

// Reject turns the waiting device away. It can't ask again while this
// window is open.
func (c *Controller) Reject(raw string) (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.usable(); err != nil {
		return Status{}, err
	}
	r, err := c.waitingLocked(raw)
	if err != nil {
		return Status{}, err
	}
	c.window.refused[r.key] = true
	c.window.waiting = nil
	r.abandon.Stop()
	c.signalLocked()
	c.log.Info(fmt.Sprintf("pairing: refused [%s] (%q)", shortID(r.key), r.name))
	return c.statusLocked(), nil
}

// Remove unpairs a device and puts it out of the tunnel at once.
func (c *Controller) Remove(raw string) (Status, error) {
	k, err := ParseDeviceID(raw)
	if err != nil {
		return Status{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.usable(); err != nil {
		return Status{}, err
	}
	if err := c.loadLocked(); err != nil {
		return Status{}, &Error{409, err.Error()}
	}
	if _, ok := c.deviceLocked(k); !ok {
		return Status{}, &Error{404, "no paired device has that ID"}
	}
	devices := slices.DeleteFunc(slices.Clone(c.devices), func(d Device) bool { return d.Key == k })
	if err := c.saveLocked(devices); err != nil {
		return Status{}, err
	}
	c.devices = devices
	delete(c.admitted, k)
	if c.tun != nil {
		c.tun.DisconnectDevice(k)
	}
	c.closeConnsLocked(k)
	c.cancelUsesLocked(k)
	c.signalLocked()
	c.log.Info(fmt.Sprintf("pairing: removed [%s]", shortID(k)))
	st := c.statusLocked()
	c.stopIfIdleLocked()
	return st, nil
}

// Shutdown takes the tunnel offline and refuses further changes.
func (c *Controller) Shutdown() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.retry != nil {
		c.retry.Stop()
	}
	if w := c.window; w != nil {
		w.timer.Stop()
		if w.waiting != nil {
			w.waiting.abandon.Stop()
		}
		c.window = nil
		c.signalLocked()
	}
	c.stopLocked()
}

type deviceKey struct{}

// DeviceFrom reports the paired device that made a request.
func DeviceFrom(ctx context.Context) (Device, bool) {
	d, ok := ctx.Value(deviceKey{}).(Device)
	return d, ok
}

// deviceConn is a connection a device made through the tunnel.
type deviceConn struct {
	*tunnel.Conn
	c    *Controller
	once sync.Once
}

func (d *deviceConn) Close() error {
	err := d.Conn.Close()
	d.once.Do(func() {
		d.c.mu.Lock()
		defer d.c.mu.Unlock()
		if set := d.c.conns[d.Device]; set != nil {
			delete(set, d)
			if len(set) == 0 {
				delete(d.c.conns, d.Device)
			}
		}
	})
	return err
}

// closeConnsLocked cuts every connection device k has open.
func (c *Controller) closeConnsLocked(k key.NodePublic) {
	for d := range c.conns[k] {
		go d.Close()
	}
}

type trackedListener struct {
	net.Listener
	c *Controller
}

func (l *trackedListener) Accept() (net.Conn, error) {
	for {
		nc, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		tc, ok := nc.(*tunnel.Conn)
		if !ok {
			nc.Close()
			continue
		}
		d := &deviceConn{Conn: tc, c: l.c}
		l.c.mu.Lock()
		set := l.c.conns[tc.Device]
		if set == nil {
			set = map[*deviceConn]struct{}{}
			l.c.conns[tc.Device] = set
		}
		set[d] = struct{}{}
		l.c.mu.Unlock()
		return d, nil
	}
}

type connKey struct{}

func connContext(ctx context.Context, nc net.Conn) context.Context {
	if d, ok := nc.(*deviceConn); ok {
		return context.WithValue(ctx, connKey{}, d.Device)
	}
	return ctx
}

// serveTunnel answers a request that came through the tunnel: a device
// asking to pair at Path, or a paired device using the API. The connection
// of any other request is cut.
func (c *Controller) serveTunnel(w http.ResponseWriter, r *http.Request) {
	k, ok := r.Context().Value(connKey{}).(key.NodePublic)
	if !ok {
		panic(http.ErrAbortHandler)
	}
	if r.URL.Path == Path {
		c.ServeExchange(w, r, k)
		return
	}
	c.mu.Lock()
	d, paired := c.deviceLocked(k)
	api := c.api
	c.mu.Unlock()
	if !paired || api == nil {
		panic(http.ErrAbortHandler)
	}
	api.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), deviceKey{}, d)))
}
