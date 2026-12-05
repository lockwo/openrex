// Package tailnet runs a separate userspace Tailscale node for OpenRex. It
// never opens a Funnel or trusts an HTTP header to identify a network peer.
package tailnet

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lockwo/openrex/internal/privatefs"
	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

// Config starts one node. AuthKey, when set, is used in place of reading
// AuthKeyFile; neither is ever logged or saved.
type Config struct {
	Dir, Hostname, ControlURL, AuthKeyFile, AuthKey string
	Tags                                            []string
	AllowMembers                                    bool
}

// ValidateControlURL accepts an HTTP(S) coordination server address.
func ValidateControlURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return fmt.Errorf("invalid tailscale control URL %q: %w", raw, err)
	case u.Scheme != "http" && u.Scheme != "https":
		return fmt.Errorf("invalid tailscale control URL %q: scheme must be http or https", raw)
	case u.Hostname() == "":
		return fmt.Errorf("invalid tailscale control URL %q: missing host", raw)
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return fmt.Errorf("invalid tailscale control URL %q: must not contain credentials, a query, or a fragment", raw)
	}
	return nil
}

// ValidateTags checks ACL tags, which need tailnet members to be admitted
// because a tagged node has no owner.
func ValidateTags(tags []string, members bool) error {
	for _, tag := range tags {
		if err := tailcfg.CheckTag(tag); err != nil {
			return fmt.Errorf("invalid tailscale advertise tag %q: %w", tag, err)
		}
	}
	if len(tags) > 0 && !members {
		return errors.New("tailscale: advertising tags gives this node a machine identity with no owner, so owner-only access would admit nobody. Pass --tailscale-allow-tailnet-members (allow_tailnet_members in the API) or drop the tags.")
	}
	return nil
}

func (c Config) validate() error {
	if !filepath.IsAbs(c.Dir) {
		return errors.New("tailnet state directory must be absolute")
	}
	if err := ValidateControlURL(c.ControlURL); err != nil {
		return err
	}
	return ValidateTags(c.Tags, c.AllowMembers)
}

func readKey(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := privatefs.OpenFile(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, 8193))
	if err != nil {
		return "", err
	}
	k := strings.TrimSpace(string(b))
	if len(b) > 8192 || k == "" || strings.IndexFunc(k, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return "", errors.New("invalid tailnet auth-key file")
	}
	return k, nil
}

// Node is a started tsnet node.
type Node struct {
	server       *tsnet.Server
	client       *local.Client
	allowMembers atomic.Bool
	log          *log.Logger
}

// Open starts enrollment. Awaiting interactive login must not prevent the
// independent local UI and terminals from becoming available.
func Open(c Config, w io.Writer) (*Node, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	key := c.AuthKey
	if key == "" {
		var err error
		if key, err = readKey(c.AuthKeyFile); err != nil {
			return nil, err
		}
	}
	if err := privatefs.EnsureDir(c.Dir); err != nil {
		return nil, err
	}
	logger := log.New(w, "OpenRex tailnet: ", 0)
	s := &tsnet.Server{Dir: c.Dir, Hostname: c.Hostname, ControlURL: c.ControlURL, AuthKey: key, AdvertiseTags: c.Tags, UserLogf: logger.Printf}
	if err := s.Start(); err != nil {
		return nil, err
	}
	lc, err := s.LocalClient()
	if err != nil {
		s.Close()
		return nil, err
	}
	n := &Node{server: s, client: lc, log: logger}
	n.allowMembers.Store(c.AllowMembers)
	return n, nil
}
func (n *Node) Close() error { return n.server.Close() }

// SetAllowMembers changes admission without restarting the node.
func (n *Node) SetAllowMembers(members bool) { n.allowMembers.Store(members) }

// Status reads the node's own state, without peers.
func (n *Node) Status(ctx context.Context) (*ipnstate.Status, error) {
	return n.client.StatusWithoutPeers(ctx)
}

// StartLogin asks the control server for a sign-in link.
func (n *Node) StartLogin(ctx context.Context) error { return n.client.StartLoginInteractive(ctx) }

// Logout signs the node out, forgetting its login.
func (n *Node) Logout(ctx context.Context) error { return n.client.Logout(ctx) }

// SetHostname renames the node, keeping its identity.
func (n *Node) SetHostname(ctx context.Context, name string) error {
	_, err := n.client.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{Hostname: name}, HostnameSet: true})
	return err
}

// Watch calls changed on every update from the node until ctx ends.
func (n *Node) Watch(ctx context.Context, changed func()) {
	for ctx.Err() == nil {
		w, err := n.client.WatchIPNBus(ctx, ipn.NotifyInitialState|ipn.NotifyNoPrivateKeys)
		if err == nil {
			for {
				if _, err = w.Next(); err != nil {
					break
				}
				changed()
			}
			w.Close()
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

func permitted(self *ipnstate.PeerStatus, who *apitype.WhoIsResponse, members bool) bool {
	if self == nil || who == nil || who.Node == nil || who.UserProfile == nil || who.Node.ID == 0 || who.Node.Expired || who.Node.Sharer != 0 || who.Node.User != who.UserProfile.ID || who.Node.User == 0 {
		return false
	}
	if members {
		return true
	}
	return self.UserID != 0 && (self.Tags == nil || self.Tags.Len() == 0) && !who.Node.IsTagged() && self.UserID == who.Node.User
}
func (n *Node) admit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Check the actual connection address against the in-process LocalAPI. ACLs
		// apply before Accept. The HTTP bearer check still applies after this gate.
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		peer, err := n.client.WhoIs(ctx, r.RemoteAddr)
		if err != nil {
			http.Error(w, "unidentified tailnet peer", http.StatusForbidden)
			return
		}
		state, err := n.client.StatusWithoutPeers(ctx)
		if err != nil || state == nil || state.BackendState != "Running" || !permitted(state.Self, peer, n.allowMembers.Load()) {
			http.Error(w, "tailnet peer not admitted", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Serve publishes only TLS on the tailnet IP. Do not accept cleartext or fall
// back to the machine's network if registration or certificate setup fails.
// ready receives the HTTPS address once the listener accepts connections.
func (n *Node) Serve(ctx context.Context, next http.Handler, ready func(string)) error {
	st, err := n.server.Up(ctx)
	if err != nil {
		return err
	}
	if st.Self == nil || st.CurrentTailnet == nil || !st.CurrentTailnet.MagicDNSEnabled || len(st.CertDomains) == 0 {
		return errors.New("enable MagicDNS and HTTPS certificates for this tailnet")
	}
	domain := strings.TrimSuffix(st.Self.DNSName, ".")
	if domain == "" || !slices.Contains(st.CertDomains, domain) {
		return errors.New("control server has not authorized HTTPS for this node name")
	}
	ln, err := n.server.Listen("tcp", ":443")
	if err != nil {
		return err
	}
	defer ln.Close()
	secure := tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if !strings.EqualFold(hello.ServerName, domain) {
			return nil, errors.New("unrecognized tailnet TLS name")
		}
		return n.client.GetCertificate(hello)
	}})
	h := http.Server{Handler: n.admit(next), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	stop := context.AfterFunc(ctx, func() { h.Close() })
	defer stop()
	ready("https://" + domain)
	n.log.Printf("listening at https://%s", domain)
	err = h.Serve(secure)
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}
