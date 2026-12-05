package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/lockwo/openrex/internal/pairing/relaylist"
	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
)

// The tunnel's ports. A device reaches the server's HTTP API, pairing
// included, on HTTPPort, and hears which relays the server waits on from
// RelayUpdatesPort.
const (
	HTTPPort         = 80
	RelayUpdatesPort = 81
)

const (
	// derpMapURL keeps tailcat from fetching a DERP map: the tunnel only
	// ever uses the relays of the relay list.
	derpMapURL     = "https://derpmap.invalid/"
	pickTimeout    = 5 * time.Second
	startTimeout   = 30 * time.Second
	retryFailed    = 30 * time.Second
	updateDeadline = 10 * time.Second
)

// Config sets up a Node.
type Config struct {
	// Dir is the pairing directory, where the tunnel keeps its state.
	Dir string
	// Source gives the relay list.
	Source *relaylist.Source
	// Allow reports whether a device may come through the tunnel.
	Allow func(key.NodePublic) bool
	// Log gets the tunnel's own messages, and tailcat's at debug level.
	Log *slog.Logger
}

// Conn is a connection a device made to HTTPPort.
type Conn struct {
	net.Conn
	Device key.NodePublic
}

// Node is the server end of the tunnel: one tailcat server on each relay
// it waits on, all with the same keys.
type Node struct {
	cfg Config
	ln  *listener

	mu      sync.Mutex
	st      state
	list    relaylist.List
	slots   map[int]*tailcat.Server
	updates map[chan struct{}]struct{}
	running bool
	closed  bool
	stop    context.CancelFunc
	done    chan struct{}
}

// NewNode makes a node that Start brings up.
func NewNode(cfg Config) *Node {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &Node{cfg: cfg, ln: newListener(), slots: map[int]*tailcat.Server{}, updates: map[chan struct{}]struct{}{}}
}

func (n *Node) statePath() string { return filepath.Join(n.cfg.Dir, StateFile) }

// Start reads or makes the tunnel's keys, plans its relays and connects to
// them. It fails when no relay could be reached.
func (n *Node) Start(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return net.ErrClosed
	}
	if n.running {
		return nil
	}
	st, err := readState(n.statePath())
	fresh := errors.Is(err, fs.ErrNotExist)
	if fresh {
		st, err = newState(), nil
	}
	if err != nil {
		return err
	}
	list, err := n.cfg.Source.Get(ctx)
	if err != nil {
		return fmt.Errorf("reading the relay list: %w", err)
	}
	next, changed := planRelays(st, list, n.nearest(ctx))
	if len(next.Relays) == 0 {
		return errors.New("the relay list has no relay to use")
	}
	if changed || fresh {
		if err := writeState(n.statePath(), next); err != nil {
			return err
		}
	}
	n.st, n.list = next, list
	if err := n.updateServersLocked(ctx); err != nil {
		return err
	}
	n.running = true
	watch, stop := context.WithCancel(context.Background())
	n.stop, n.done = stop, make(chan struct{})
	go n.watch(watch, n.done)
	return nil
}

// nearest picks the candidate relay with the lowest latency, or the first
// when none can be measured.
func (n *Node) nearest(ctx context.Context) picker {
	return func(c []relaylist.Relay) int {
		if len(c) == 1 {
			return c[0].ID
		}
		dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{}}
		for _, r := range c {
			dm.Regions[tailcfg.DERPRegionID(r.ID)] = relaylist.Region(r)
		}
		pctx, cancel := context.WithTimeout(ctx, pickTimeout)
		defer cancel()
		if id, err := tailcat.PickBestRegion(pctx, dm); err == nil && id != 0 {
			return int(id)
		}
		return c[0].ID
	}
}

// regionFor is the DERP region of relay id.
func (n *Node) regionFor(id int) (*tailcfg.DERPRegion, error) {
	r, ok := n.list.Relay(id)
	if !ok || r.Host == "" {
		return nil, fmt.Errorf("relay %d has no node to connect to", id)
	}
	return relaylist.Region(r), nil
}

// updateServersLocked runs a tailcat server on each planned relay, and on
// each relay the tunnel left that isn't retired, and stops the others. It
// fails only when no server runs.
func (n *Node) updateServersLocked(ctx context.Context) error {
	want := append(slices.Clone(n.st.Relays), n.st.Previous...)
	for id, s := range n.slots {
		if !slices.Contains(want, id) {
			delete(n.slots, id)
			go s.Close()
		}
	}
	var first error
	for _, id := range want {
		if n.slots[id] != nil {
			continue
		}
		if err := n.startSlotLocked(ctx, id); err != nil {
			n.cfg.Log.Warn("pairing: connecting to a relay failed", "relay", id, "error", err)
			if first == nil {
				first = err
			}
		}
	}
	if len(n.slots) == 0 {
		if first == nil {
			first = errors.New("the tunnel has no relay")
		}
		return first
	}
	return nil
}

func (n *Node) startSlotLocked(ctx context.Context, id int) error {
	region, err := n.regionFor(id)
	if err != nil {
		return err
	}
	s := &tailcat.Server{
		Key:          n.st.Key,
		PresharedKey: n.st.PresharedKey,
		Logf:         n.tailcatLogf(),
		Region:       region,
		DERPMapURL:   derpMapURL,
		DERPMapCache: refuseDERPMapCache{},
		AllowClient: func(k key.NodePublic) bool {
			return n.cfg.Allow != nil && n.cfg.Allow(k)
		},
		ServedTCPPorts: []filter.PortRange{{First: HTTPPort, Last: HTTPPort}, {First: RelayUpdatesPort, Last: RelayUpdatesPort}},
		ServedUDPPorts: []filter.PortRange{},
	}
	s.OnTCP = func(port uint16) func(net.Conn) {
		switch port {
		case HTTPPort:
			return func(c net.Conn) {
				k, ok := s.PeerKey(c.RemoteAddr())
				if !ok {
					c.Close()
					return
				}
				n.ln.deliver(&Conn{Conn: c, Device: k})
			}
		case RelayUpdatesPort:
			return n.serveRelayUpdates
		}
		return nil
	}
	sctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	if err := s.StartContext(sctx); err != nil {
		s.Close()
		return fmt.Errorf("connecting to relay %d: %w", id, err)
	}
	n.slots[id] = s
	return nil
}

func (n *Node) tailcatLogf() logger.Logf {
	log := n.cfg.Log
	return func(format string, args ...any) {
		if log.Enabled(context.Background(), slog.LevelDebug) {
			log.Debug("pairing: tunnel: " + fmt.Sprintf(format, args...))
		}
	}
}

// watch keeps the relays up to date: it reads the relay list again when it
// grows old, and retries relays it couldn't reach.
func (n *Node) watch(ctx context.Context, done chan struct{}) {
	defer close(done)
	for {
		n.mu.Lock()
		wait := jitter(n.list.MaxAge())
		if len(n.slots) < len(n.st.Relays)+len(n.st.Previous) {
			wait = min(wait, retryFailed)
		}
		n.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		n.check(ctx)
	}
}

func jitter(d time.Duration) time.Duration {
	return d - d/10 + rand.N(d/5+1)
}

func (n *Node) check(ctx context.Context) {
	list, err := n.cfg.Source.Get(ctx)
	if err != nil {
		n.cfg.Log.Warn("pairing: reading the relay list failed", "error", err)
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.running {
		return
	}
	n.list = list
	next, changed := planRelays(n.st, list, n.nearest(ctx))
	if changed && len(next.Relays) > 0 {
		if err := writeState(n.statePath(), next); err != nil {
			n.cfg.Log.Warn("pairing: "+err.Error(), "relays", next.Relays)
			return
		}
		moved := !slices.Equal(n.st.Relays, next.Relays)
		n.st = next
		if moved {
			n.cfg.Log.Info("pairing: the tunnel moved to other relays", "relays", next.Relays)
			for ch := range n.updates {
				select {
				case ch <- struct{}{}:
				default:
				}
			}
		}
	}
	if err := n.updateServersLocked(ctx); err != nil {
		n.cfg.Log.Warn("pairing: no relay is reachable", "error", err)
	}
}

// serveRelayUpdates tells a device which relays the tunnel waits on, at
// once and again each time they change, one JSON object per line.
func (n *Node) serveRelayUpdates(c net.Conn) {
	defer c.Close()
	ch := make(chan struct{}, 1)
	ch <- struct{}{}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	n.updates[ch] = struct{}{}
	done := n.done
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		delete(n.updates, ch)
		n.mu.Unlock()
	}()
	gone := make(chan struct{})
	go func() {
		var b [64]byte
		for {
			if _, err := c.Read(b[:]); err != nil {
				close(gone)
				return
			}
		}
	}()
	for {
		select {
		case <-ch:
		case <-gone:
			return
		case <-done:
			return
		}
		n.mu.Lock()
		line := appendRelayUpdate(nil, n.st.Relays)
		n.mu.Unlock()
		_ = c.SetWriteDeadline(time.Now().Add(updateDeadline))
		if _, err := c.Write(line); err != nil {
			return
		}
	}
}

func appendRelayUpdate(b []byte, relays []int) []byte {
	j, _ := json.Marshal(struct {
		Relays []int `json:"relays"`
	}{relays})
	return append(append(b, j...), '\n')
}

// Address is the tunnel's address, once it has started.
func (n *Node) Address() Address {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.running {
		return Address{}
	}
	return Address{
		Server:       n.st.Key.Public(),
		Disco:        tailcat.DiscoPublicForNode(n.st.Key).DiscoPublic,
		PresharedKey: n.st.PresharedKey,
		Relays:       slices.Clone(n.st.Relays),
	}
}

// Relays are the relays the tunnel waits on.
func (n *Node) Relays() []int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.st.Relays)
}

// Listener accepts the connections devices make to HTTPPort, each a *Conn.
func (n *Node) Listener() net.Listener { return n.ln }

// DisconnectDevice drops device k from every relay, so that it must be let
// in again to come back.
func (n *Node) DisconnectDevice(k key.NodePublic) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, s := range n.slots {
		s.DisconnectClient(k)
	}
}

// Close takes the tunnel offline for good.
func (n *Node) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed, n.running = true, false
	slots := n.slots
	n.slots = map[int]*tailcat.Server{}
	stop, done := n.stop, n.done
	n.mu.Unlock()
	n.ln.Close()
	if stop != nil {
		stop()
		<-done
	}
	var wg sync.WaitGroup
	for _, s := range slots {
		wg.Go(func() { s.Close() })
	}
	wg.Wait()
	return nil
}

// refuseDERPMapCache keeps tailcat from using a DERP map it fetched.
type refuseDERPMapCache struct{}

func (refuseDERPMapCache) Get(string) ([]byte, string, time.Time, bool) {
	return nil, "", time.Time{}, false
}
func (refuseDERPMapCache) Put(string, []byte, string) error { return nil }

// listener hands the node's HTTP connections to an http.Server.
type listener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newListener() *listener {
	return &listener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *listener) deliver(c net.Conn) {
	select {
	case l.conns <- c:
	case <-l.closed:
		c.Close()
	}
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *listener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *listener) Addr() net.Addr { return tunnelAddr{} }

type tunnelAddr struct{}

func (tunnelAddr) Network() string { return "pairing" }
func (tunnelAddr) String() string  { return "pairing" }
