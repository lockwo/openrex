package server

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/lockwo/openrex/internal/apitypes"
	"github.com/lockwo/openrex/internal/pairing"
)

// UsePairing installs device pairing.
func (s *Server) UsePairing(p *pairing.Controller) {
	s.mu.Lock()
	s.pairing = p
	s.mu.Unlock()
}

// PairingStatus is the pairing member of server.status, or nil on a server
// that can't pair devices.
func (s *Server) PairingStatus() any {
	s.mu.RLock()
	p := s.pairing
	s.mu.RUnlock()
	if p == nil {
		return nil
	}
	return p.Status()
}

// OwnerLocal reports a caller that may use the local-only methods: one on
// the server's own socket, or the owner's token over loopback. A paired
// device never may, wherever its connection arrives.
func OwnerLocal(ctx context.Context) bool {
	_, device := pairing.DeviceFrom(ctx)
	return !device && !remoteCaller(ctx)
}

func localOnly(ctx context.Context, name string) error {
	if !OwnerLocal(ctx) {
		return &fault{403, name + " is accepted only over the server's local socket"}
	}
	return nil
}

// pairingFault keeps the status a pairing failure carries.
func pairingFault(err error) error {
	var p *pairing.Error
	if errors.As(err, &p) {
		return &fault{p.Code, p.Msg}
	}
	return err
}

type pairingResult struct {
	Pairing pairing.Status `json:"pairing"`
}

type pairingOpenResult struct {
	Pairing pairing.Status `json:"pairing"`
	Link    string         `json:"link"`
}

func (s *Server) rexPairing(ctx context.Context, name string, raw json.RawMessage) (any, error) {
	if err := localOnly(ctx, name); err != nil {
		return nil, err
	}
	s.mu.RLock()
	p := s.pairing
	s.mu.RUnlock()
	if p == nil {
		return nil, &fault{501, "this server cannot pair devices"}
	}
	var st pairing.Status
	var err error
	switch name {
	case "server.pairing.open":
		var in apitypes.ServerPairingOpenInput
		if err := rexNetapiStruct(name, raw, &in); err != nil {
			return nil, err
		}
		link, st, err := p.Open(ctx, in.Name)
		if err != nil {
			return nil, pairingFault(err)
		}
		return pairingOpenResult{st, link}, nil
	case "server.pairing.close":
		if err := rexNetapiStruct(name, raw, &apitypes.ServerPairingCloseInput{}); err != nil {
			return nil, err
		}
		st = p.Close()
	case "server.pairing.confirm":
		var in apitypes.ServerPairingConfirmInput
		if err := rexNetapiStruct(name, raw, &in); err != nil {
			return nil, err
		}
		st, err = p.Confirm(in.DeviceID)
	case "server.pairing.reject":
		var in apitypes.ServerPairingRejectInput
		if err := rexNetapiStruct(name, raw, &in); err != nil {
			return nil, err
		}
		st, err = p.Reject(in.DeviceID)
	case "server.pairing.remove":
		var in apitypes.ServerPairingRemoveInput
		if err := rexNetapiStruct(name, raw, &in); err != nil {
			return nil, err
		}
		st, err = p.Remove(in.DeviceID)
	}
	if err != nil {
		return nil, pairingFault(err)
	}
	return pairingResult{st}, nil
}
