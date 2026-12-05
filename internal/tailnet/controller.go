package tailnet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/util/dnsname"
)

// DefaultHostname names a node when neither the server nor the caller does.
const DefaultHostname = "rex"

// requestTimeout bounds the sign-in and sign-out requests made on a caller's
// behalf. Tailscale keeps retrying a sign-in in the background.
const requestTimeout = 10 * time.Second

// Error carries the HTTP status a failure maps to.
type Error struct {
	Status int
	Text   string
}

func (e *Error) Error() string   { return e.Text }
func (e *Error) StatusCode() int { return e.Status }

// Account is the Tailscale login that signed the node in.
type Account struct {
	LoginName string `json:"login_name"`
}

// HTTPS is the state of the node's HTTPS listener.
type HTTPS struct {
	State string `json:"state"`
	URL   string `json:"url,omitempty"`
}

// Status is what server.status and the server.tailscale methods report.
type Status struct {
	Error               string   `json:"error,omitempty"`
	State               string   `json:"state"`
	DNSName             string   `json:"dns_name,omitempty"`
	AuthURL             string   `json:"auth_url,omitempty"`
	Account             *Account `json:"account,omitempty"`
	TailnetName         string   `json:"tailnet_name,omitempty"`
	AllowTailnetMembers bool     `json:"allow_tailnet_members"`
	Tags                []string `json:"tags,omitempty"`
	HTTPS               *HTTPS   `json:"https,omitempty"`
	ControlURL          string   `json:"control_url,omitempty"`
}

// EnableRequest turns the node on. Only AllowMembers applies to a node that
// is already on. AuthKeyFile is read when AuthKey is empty.
type EnableRequest struct {
	Hostname     string
	AllowMembers bool
	AuthKey      string
	AuthKeyFile  string
	Tags         []string
	ControlURL   string
}

// backend is a started node. *Node is the real one.
type backend interface {
	Status(context.Context) (*ipnstate.Status, error)
	StartLogin(context.Context) error
	Logout(context.Context) error
	SetHostname(context.Context, string) error
	SetAllowMembers(bool)
	Watch(context.Context, func())
	Serve(context.Context, http.Handler, func(string)) error
	Close() error
}

// Controller turns the node on and off while the server runs. Whether it is
// on is not saved: a restarted server goes back to its start flags. The node
// identity is saved below the state root, once per control server.
type Controller struct {
	root, control string
	handler       http.Handler
	log           io.Writer
	start         func(Config) (backend, error)
	// OnChange receives each new status. It is set before the first Enable.
	OnChange func(Status)

	mu       sync.Mutex
	hostname string
	members  bool
	failure  string
	stopping bool
	run      *running
	last     *Status
	notify   sync.Mutex
}

type running struct {
	node    backend
	control string
	cancel  context.CancelFunc
	done    sync.WaitGroup
	// Guarded by the controller's mu.
	httpsURL string
	login    bool
}

// NewController serves handler over the node it starts. root holds the node
// identities; hostname and control are the server's configured defaults.
func NewController(root, hostname, control string, handler http.Handler, log io.Writer) *Controller {
	c := &Controller{root: root, control: control, hostname: hostname, handler: handler, log: log}
	c.start = func(cfg Config) (backend, error) { return Open(cfg, log) }
	return c
}

// nodeDir keeps each control server's login apart, so moving a node to
// another control server signs it in again.
func nodeDir(control string) string {
	if control == "" {
		return "node"
	}
	sum := sha256.Sum256([]byte(control))
	return "node-" + hex.EncodeToString(sum[:8])
}

func (c *Controller) changed() {
	c.notify.Lock()
	defer c.notify.Unlock()
	st := c.Status(context.Background())
	c.mu.Lock()
	same := c.last != nil && reflect.DeepEqual(*c.last, st)
	c.last = &st
	onChange := c.OnChange
	c.mu.Unlock()
	if !same && onChange != nil {
		onChange(st)
	}
}

// Status reports the node's state, or disabled.
func (c *Controller) Status(ctx context.Context) Status {
	c.mu.Lock()
	r, members, failure := c.run, c.members, c.failure
	var httpsURL string
	if r != nil {
		httpsURL = r.httpsURL
	}
	c.mu.Unlock()
	if r == nil {
		return Status{Error: failure, State: "disabled", AllowTailnetMembers: members}
	}
	out := Status{State: "starting", AllowTailnetMembers: members, HTTPS: &HTTPS{State: "pending"}, ControlURL: r.control}
	if httpsURL != "" {
		out.HTTPS = &HTTPS{State: "available", URL: httpsURL}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	st, err := r.node.Status(ctx)
	if err != nil || st == nil {
		return out
	}
	switch st.BackendState {
	case "NeedsLogin":
		out.State = "needs_login"
		out.AuthURL = st.AuthURL
	case "NeedsMachineAuth":
		out.State = "needs_machine_approval"
	case "Running":
		out.State = "running"
	}
	if self := st.Self; self != nil {
		out.DNSName = strings.TrimSuffix(self.DNSName, ".")
		if self.Tags != nil && self.Tags.Len() > 0 {
			out.Tags = self.Tags.AsSlice()
		} else if u, ok := st.User[self.UserID]; ok && self.UserID != 0 && u.LoginName != "" {
			out.Account = &Account{u.LoginName}
		}
	}
	if st.CurrentTailnet != nil {
		out.TailnetName = st.CurrentTailnet.Name
	}
	return out
}

// Enable starts the node, or only applies AllowMembers to a node already on.
func (c *Controller) Enable(ctx context.Context, req EnableRequest) (Status, error) {
	c.mu.Lock()
	if c.stopping {
		c.mu.Unlock()
		return Status{}, &Error{409, "server is shutting down"}
	}
	if c.run != nil {
		c.members = req.AllowMembers
		c.run.node.SetAllowMembers(req.AllowMembers)
		c.mu.Unlock()
		c.changed()
		return c.Status(ctx), nil
	}
	control := req.ControlURL
	if control == "" {
		control = c.control
	}
	if err := ValidateControlURL(control); err != nil {
		c.mu.Unlock()
		return Status{}, &Error{400, err.Error()}
	}
	if err := ValidateTags(req.Tags, req.AllowMembers); err != nil {
		c.mu.Unlock()
		return Status{}, &Error{400, err.Error()}
	}
	hostname := req.Hostname
	if hostname == "" {
		hostname = c.hostname
	}
	if hostname == "" {
		hostname = DefaultHostname
	}
	node, err := c.start(Config{Dir: filepath.Join(c.root, nodeDir(control)), Hostname: hostname, ControlURL: control, AuthKey: req.AuthKey, AuthKeyFile: req.AuthKeyFile, Tags: req.Tags, AllowMembers: req.AllowMembers})
	if err != nil {
		c.mu.Unlock()
		return Status{}, &Error{500, fmt.Sprintf("starting tailscale node: %v", err)}
	}
	runCtx, cancel := context.WithCancel(context.Background())
	r := &running{node: node, control: control, cancel: cancel}
	c.run, c.members, c.failure = r, req.AllowMembers, ""
	r.done.Add(2)
	go func() {
		defer r.done.Done()
		node.Watch(runCtx, c.changed)
	}()
	go func() {
		defer r.done.Done()
		err := node.Serve(runCtx, c.handler, func(url string) {
			c.mu.Lock()
			r.httpsURL = url
			c.mu.Unlock()
			c.changed()
		})
		if err != nil && runCtx.Err() == nil {
			c.fail(r, err)
		}
	}()
	c.mu.Unlock()
	c.changed()
	return c.Status(ctx), nil
}

// fail turns the node off after its HTTPS listener failed.
func (c *Controller) fail(r *running, err error) {
	c.mu.Lock()
	if c.run != r {
		c.mu.Unlock()
		return
	}
	c.run, c.failure = nil, err.Error()
	c.mu.Unlock()
	if c.log != nil {
		fmt.Fprintf(c.log, "OpenRex tailnet: %v (built-in Tailscale is off; the local server remains available)\n", err)
	}
	r.cancel()
	_ = r.node.Close()
	c.changed()
}

// stop closes a node that was taken out of c.run. The caller holds no lock.
func (r *running) stop() {
	r.cancel()
	_ = r.node.Close()
	r.done.Wait()
}

// Disable turns the node off, keeping its sign-in.
func (c *Controller) Disable(ctx context.Context) Status {
	c.mu.Lock()
	r := c.run
	c.run = nil
	c.mu.Unlock()
	if r != nil {
		r.stop()
		c.changed()
	}
	return c.Status(ctx)
}

func (c *Controller) current() *running {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.run
}

// Login asks for a sign-in link, unless a sign-in is already under way.
func (c *Controller) Login(ctx context.Context) (Status, error) {
	r := c.current()
	if r == nil {
		return Status{}, &Error{409, "enable Tailscale before requesting a sign-in link"}
	}
	st := c.Status(ctx)
	c.mu.Lock()
	pending := st.State == "needs_login" && (st.AuthURL != "" || r.login)
	if !pending {
		r.login = true
	}
	c.mu.Unlock()
	if !pending {
		ctx, cancel := context.WithTimeout(ctx, requestTimeout)
		err := r.node.StartLogin(ctx)
		cancel()
		if err != nil {
			c.mu.Lock()
			r.login = false
			c.mu.Unlock()
			return Status{}, &Error{500, fmt.Sprintf("requesting tailscale login: %v", err)}
		}
	}
	return c.Status(ctx), nil
}

// Logout signs the node out and turns it off. A node that is off keeps its
// saved sign-in.
func (c *Controller) Logout(ctx context.Context) (Status, error) {
	r := c.current()
	if r == nil {
		return c.Status(ctx), nil
	}
	lctx, cancel := context.WithTimeout(ctx, requestTimeout)
	err := r.node.Logout(lctx)
	cancel()
	if err != nil {
		return Status{}, &Error{500, fmt.Sprintf("logging out tailscale node: %v", err)}
	}
	c.mu.Lock()
	if c.run == r {
		c.run = nil
	} else {
		r = nil
	}
	c.mu.Unlock()
	if r != nil {
		r.stop()
		c.changed()
	}
	return c.Status(ctx), nil
}

// Rename changes the node's name. Later enables use it until the server exits.
func (c *Controller) Rename(ctx context.Context, name string) (Status, error) {
	r := c.current()
	if r == nil {
		return Status{}, &Error{409, "enable Tailscale before renaming it, or pass the hostname when enabling it"}
	}
	if err := dnsname.ValidLabel(name); err != nil {
		return Status{}, &Error{400, err.Error()}
	}
	if err := r.node.SetHostname(ctx, name); err != nil {
		return Status{}, &Error{500, fmt.Sprintf("renaming tailscale node: %v", err)}
	}
	c.mu.Lock()
	c.hostname = name
	c.mu.Unlock()
	c.changed()
	return c.Status(ctx), nil
}

// Close turns the node off for good, as the server shuts down.
func (c *Controller) Close() error {
	c.mu.Lock()
	c.stopping = true
	r := c.run
	c.run = nil
	c.mu.Unlock()
	if r != nil {
		r.stop()
	}
	return nil
}
