package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/lockwo/openrex/internal/apitypes"
	"github.com/lockwo/openrex/internal/hosts"
)

// UseHostsDir keeps the host list below dir, the server's state directory.
// A server started with --restore=false still keeps its hosts, as Rex does.
func (s *Server) UseHostsDir(dir string) {
	s.mu.Lock()
	s.hosts = hosts.NewStore(dir)
	s.mu.Unlock()
}

func (s *Server) hostStore() (*hosts.Store, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.hosts == nil {
		return nil, &fault{501, "this server was started without a state directory, so it cannot store hosts"}
	}
	return s.hosts, nil
}

// hostFault keeps the status of a store failure for both transports.
func hostFault(err error) error {
	var coded *hosts.Error
	if errors.As(err, &coded) {
		return &fault{coded.Status, coded.Text}
	}
	return err
}

type rexHostList struct {
	Hosts       json.RawMessage    `json:"hosts"`
	Hash        string             `json:"hash"`
	Diagnostics []hosts.Diagnostic `json:"diagnostics,omitempty"`
}

// declaredHosts are the rex.host declarations of the last configuration
// file load that worked.
func (s *Server) declaredHosts() []hosts.Declared {
	var out []hosts.Declared
	for _, h := range s.ConfigHosts() {
		out = append(out, hosts.Declared{Label: h.Label, ID: h.ID, Icon: h.Icon, Endpoints: h.Endpoints, Source: h.Source})
	}
	return out
}

// hostView merges the declared hosts with the stored ones. A server without
// a state directory lists only the declared hosts.
func (s *Server) hostView() (hosts.View, error) {
	s.mu.RLock()
	store := s.hosts
	s.mu.RUnlock()
	if store == nil {
		return hosts.Merge(s.declaredHosts(), nil, nil), nil
	}
	view, err := store.List(s.declaredHosts())
	return view, hostFault(err)
}

// hostsHash identifies the host list, as hosts_changed reports it.
func (s *Server) hostsHash() (string, error) {
	view, err := s.hostView()
	if err != nil {
		return "", err
	}
	_, hash, err := hosts.Listing(view.Hosts)
	return hash, err
}

func (s *Server) rexHostsList() (any, error) {
	view, err := s.hostView()
	if err != nil {
		return nil, err
	}
	b, hash, err := hosts.Listing(view.Hosts)
	if err != nil {
		return nil, err
	}
	// The warnings of the configuration file's rex.host calls come first,
	// then those about combining the declarations with the stored hosts.
	var diags []hosts.Diagnostic
	s.cfg.mu.Lock()
	if s.cfg.good != nil {
		for _, d := range s.cfg.good.HostDiagnostics {
			diags = append(diags, hosts.Diagnostic{Severity: d.Severity, Source: d.Source, Message: d.Message})
		}
	}
	s.cfg.mu.Unlock()
	return rexHostList{b, hash, append(diags, view.Diagnostics...)}, nil
}

func (s *Server) rexHostsPut(raw json.RawMessage) (any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, &fault{400, "invalid hosts.put request: unexpected end of JSON input"}
	}
	// Rex decodes the host as a jsontext.Value, which its error names.
	var p struct {
		Host json.RawMessage `json:"host"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, &fault{400, "invalid hosts.put request: " + err.Error()}
	}
	rec, err := hosts.DecodeRecord(p.Host)
	if err != nil {
		return nil, &fault{400, "host record host: " + err.Error()}
	}
	if err := rec.Validate(); err != nil {
		return nil, &fault{400, err.Error()}
	}
	store, err := s.hostStore()
	if err != nil {
		return nil, err
	}
	stored, view, changed, err := store.Put(rec, s.declaredHosts(), time.Now())
	if err != nil {
		return nil, hostFault(err)
	}
	_, hash, err := hosts.Listing(view.Hosts)
	if err != nil {
		return nil, err
	}
	if changed {
		s.Events.Emit("hosts.changed", "", "", map[string]string{"hash": hash})
	}
	return struct {
		Host *hosts.Record `json:"host"`
		Hash string        `json:"hash"`
	}{stored, hash}, nil
}

func (s *Server) rexHostsRemove(raw json.RawMessage) (any, error) {
	var p apitypes.HostsRemoveInput
	if err := rexNetapiStruct("hosts.remove", raw, &p); err != nil {
		return nil, err
	}
	var id string
	if p.ID != nil {
		id = string(*p.ID)
	}
	store, err := s.hostStore()
	if err != nil {
		return nil, err
	}
	removed, view, err := store.Remove(id, s.declaredHosts())
	if err != nil {
		return nil, hostFault(err)
	}
	_, hash, err := hosts.Listing(view.Hosts)
	if err != nil {
		return nil, err
	}
	if removed {
		s.Events.Emit("hosts.changed", "", "", map[string]string{"hash": hash})
	}
	return struct {
		Removed bool   `json:"removed"`
		Hash    string `json:"hash"`
	}{removed, hash}, nil
}
