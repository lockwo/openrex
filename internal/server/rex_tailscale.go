package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"

	"github.com/lockwo/openrex/internal/apitypes"
)

// TailscaleEnable is a server.tailscale.enable request. AuthKeyFile is read
// only for the server's own start flags.
type TailscaleEnable struct {
	Hostname     string
	AllowMembers bool
	AuthKey      string
	AuthKeyFile  string
	Tags         []string
	ControlURL   string
}

// Tailscale turns built-in Tailscale on and off while the server runs. Its
// results are the status objects server.status reports.
type Tailscale interface {
	Status(context.Context) any
	Enable(context.Context, TailscaleEnable) (any, error)
	Disable(context.Context) any
	Login(context.Context) (any, error)
	Logout(context.Context) (any, error)
	Rename(context.Context, string) (any, error)
}

// UseTailscale installs the built-in Tailscale control.
func (s *Server) UseTailscale(t Tailscale) {
	s.mu.Lock()
	s.tailscale = t
	s.mu.Unlock()
}

// TailscaleStatus is the tailscale member of server.status.
func (s *Server) TailscaleStatus(ctx context.Context) any {
	s.mu.RLock()
	t := s.tailscale
	s.mu.RUnlock()
	if t == nil {
		return map[string]any{"state": "disabled", "allow_tailnet_members": false}
	}
	return t.Status(ctx)
}

// remoteCaller reports an HTTP request that did not arrive on loopback, such
// as one over the tailnet. The native socket's requests carry no address.
func remoteCaller(ctx context.Context) bool {
	addr, ok := ctx.Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return false
	}
	tcp, ok := addr.(*net.TCPAddr)
	return !ok || !tcp.IP.IsLoopback()
}

// tailscaleFault keeps the status a control failure carries.
func tailscaleFault(err error) error {
	var coded interface{ StatusCode() int }
	if errors.As(err, &coded) {
		return &fault{coded.StatusCode(), err.Error()}
	}
	return err
}

type tailscaleResult struct {
	Tailscale any `json:"tailscale"`
}

func (s *Server) rexTailscale(ctx context.Context, name string, raw json.RawMessage) (any, error) {
	if err := localOnly(ctx, name); err != nil {
		return nil, err
	}
	s.mu.RLock()
	t := s.tailscale
	s.mu.RUnlock()
	if t == nil {
		return nil, &fault{501, "this server cannot run built-in Tailscale"}
	}
	decode := func(dst any) error { return rexNetapiStruct(name, raw, dst) }
	var result any
	var err error
	switch name {
	case "server.tailscale.enable":
		var p apitypes.ServerTailscaleEnableInput
		if err := decode(&p); err != nil {
			return nil, err
		}
		result, err = t.Enable(ctx, TailscaleEnable{Hostname: p.Hostname, AllowMembers: p.AllowTailnetMembers, AuthKey: p.AuthKey, Tags: p.AdvertiseTags, ControlURL: p.ControlURL})
	case "server.tailscale.disable":
		if err := decode(&apitypes.ServerTailscaleDisableInput{}); err != nil {
			return nil, err
		}
		result = t.Disable(ctx)
	case "server.tailscale.login":
		if err := decode(&apitypes.ServerTailscaleLoginInput{}); err != nil {
			return nil, err
		}
		result, err = t.Login(ctx)
	case "server.tailscale.logout":
		if err := decode(&apitypes.ServerTailscaleLogoutInput{}); err != nil {
			return nil, err
		}
		result, err = t.Logout(ctx)
	case "server.tailscale.rename":
		var p apitypes.ServerTailscaleRenameInput
		if err := decode(&p); err != nil {
			return nil, err
		}
		result, err = t.Rename(ctx, p.Hostname)
	}
	if err != nil {
		return nil, tailscaleFault(err)
	}
	return tailscaleResult{result}, nil
}
