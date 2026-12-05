package rexcontrol

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os/user"

	"github.com/lockwo/openrex/internal/loginserver/forwarded"
	"tailscale.com/client/local"
	"tailscale.com/tailcfg"
)

// Tailnet identifies callers through the host's tailscaled, for tailnet://
// and tailnet-serve:// listeners. Only the Tailscale user who owns the host
// gets in, unless Identified lets in everyone tailscaled can identify.
type Tailnet struct {
	Client     *local.Client
	Identified bool
	owner      tailcfg.UserID
	ownerLogin string
	ips        []string
}

// NewTailnet asks tailscaled at socket (the platform's socket when empty)
// who owns this host.
func NewTailnet(ctx context.Context, socket string, identified bool) (*Tailnet, error) {
	lc := &local.Client{Socket: socket, UseSocketOnly: socket != ""}
	st, err := lc.Status(ctx)
	if err != nil {
		return nil, err
	}
	t := &Tailnet{Client: lc, Identified: identified}
	if st.Self != nil && (st.Self.Tags == nil || st.Self.Tags.Len() == 0) {
		t.owner = st.Self.UserID
		t.ownerLogin = st.User[st.Self.UserID].LoginName
	}
	for _, ip := range st.TailscaleIPs {
		t.ips = append(t.ips, ip.String())
	}
	return t, nil
}

// Admission names the listener's rule as server.status reports it.
func (t *Tailnet) Admission() string {
	if t.Identified {
		return "tailscale_identified"
	}
	return "tailscale_owner"
}

// Listen listens on host:port, or with no host on each tailnet address.
func (t *Tailnet) Listen(addr string) ([]net.Listener, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	hosts := []string{host}
	if host == "" {
		if len(t.ips) == 0 {
			return nil, errors.New("this host has no tailnet address; is tailscaled logged in?")
		}
		hosts = t.ips
	}
	var ls []net.Listener
	for _, h := range hosts {
		l, err := net.Listen("tcp", net.JoinHostPort(h, port))
		if err != nil {
			for _, l := range ls {
				l.Close()
			}
			return nil, err
		}
		ls = append(ls, l)
	}
	return ls, nil
}

var errNotAdmitted = errors.New("this tailnet identity may not use this server")

func (t *Tailnet) principal(login, node string) any {
	return rexPrincipal{Kind: "tailscale", Transport: "tailscale", Display: login, LoginName: login, Node: node}
}

// AdmitAddress names a caller of a tailnet:// listener by its address.
func (t *Tailnet) AdmitAddress(r *http.Request) (any, error) {
	who, err := t.Client.WhoIs(r.Context(), r.RemoteAddr)
	if err != nil || who.Node == nil {
		return nil, errNotAdmitted
	}
	login := ""
	if who.UserProfile != nil {
		login = who.UserProfile.LoginName
	}
	tagged := who.Node.IsTagged()
	if !t.Identified && (tagged || t.owner == 0 || who.Node.User != t.owner) {
		return nil, errNotAdmitted
	}
	if tagged {
		login = who.Node.ComputedName
	}
	return t.principal(login, who.Node.ComputedName), nil
}

// AdmitServe names a caller that Tailscale Serve forwarded. Serve names
// the user but not a tagged device, which therefore cannot connect.
func (t *Tailnet) AdmitServe(r *http.Request) (any, error) {
	login := r.Header.Get("Tailscale-User-Login")
	if login == "" || !t.Identified && (t.ownerLogin == "" || login != t.ownerLogin) {
		return nil, errNotAdmitted
	}
	return t.principal(login, ""), nil
}

// ErrUnclassified refuses a request that the listener could not name, as a
// login-server:// listener does without a valid identity for this account.
var ErrUnclassified = errors.New("connection was not classified by its listener")

// AdmitLoginServer names the caller that the login server forwarded: the
// principal it identified, with the login server added to its path. The
// identity must be for this server's own account.
func AdmitLoginServer(r *http.Request) (any, error) {
	id, err := forwarded.Decode(r.Header.Get(forwarded.Header))
	if err != nil {
		return nil, ErrUnclassified
	}
	if u, err := user.Current(); err != nil || id.Account != u.Username {
		return nil, ErrUnclassified
	}
	p := obj(id.Principal)
	path, _ := p["path"].([]any)
	p["path"] = append(path, "login-server")
	return p, nil
}
