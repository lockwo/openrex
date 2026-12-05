package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lockwo/openrex/internal/apitypes"
	"github.com/lockwo/openrex/internal/config"
)

// The configuration file, init.lua, binds keys, defines actions and
// declares hosts. The server loads it at start and on server.config_reload,
// keeping the bindings, actions and hosts of the last load that worked.
// Clients ask for their keymap with client.keymap and run the file's actions
// with client.action. client.perform asks another client to perform one of
// its own actions, which it answers with client.reply.

type configState struct {
	mu         sync.Mutex
	path       string
	generation int
	exists     bool
	hash       string
	diags      []config.Diagnostic
	good       *config.State
	// stale says the last load failed, so good is an earlier one. A
	// keymap reports the failed load's problems with good's bindings.
	stale     bool
	scripts   map[string]*config.State   // client.set_script, by client.
	actions   map[string][]config.Action // Actions each client declared.
	calls     map[string]*clientCall     // Waiting for client.reply, by call ID.
	nextCall  map[string]uint64          // Call IDs count per client that answers them.
	prompting map[string]bool            // Clients showing a prompt.
	lines     map[string]*performLine    // client.perform requests, by target.
}

type clientCall struct {
	target, id string // The client that must reply, and its call ID.
	done       chan callReply
	// validate checks a result before the reply is accepted, for prompts.
	validate func(json.RawMessage) string
}

type callReply struct {
	result json.RawMessage
	err    *codedFault
	from   *clientCall
}

type performLine struct {
	turn    chan struct{}
	waiting int
}

// codedFault is an error with a wire code of its own.
type codedFault struct {
	status        int
	code, message string
}

func (e *codedFault) Error() string   { return e.message }
func (e *codedFault) StatusCode() int { return e.status }
func (e *codedFault) Code() string    { return e.code }

var codeStatus = map[string]int{"bad_request": 400, "refused": 403, "not_found": 404, "conflict": 409, "internal": 500, "internal_error": 500, "method_not_found": 404, "not_supported": 501, "client_unavailable": 503, "timeout": 504}

func coded(code, message string) *codedFault {
	status, ok := codeStatus[code]
	if !ok {
		status = 500
	}
	return &codedFault{status, code, message}
}

// UseConfig loads the configuration file at path, as the server does at
// start. Without it the server has no configuration file loaded.
func (s *Server) UseConfig(path string) {
	s.cfg.mu.Lock()
	s.cfg.path = path
	s.cfg.mu.Unlock()
	s.reloadConfig()
}

// ConfigStatus is server.status's config member.
func (s *Server) ConfigStatus() map[string]any {
	s.cfg.mu.Lock()
	defer s.cfg.mu.Unlock()
	return map[string]any{"generation": s.cfg.generation, "hash": s.cfg.hash}
}

func sameHosts(a, b []config.Host) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.Label != y.Label || x.ID != y.ID || x.Icon != y.Icon || !slices.Equal(x.Endpoints, y.Endpoints) {
			return false
		}
	}
	return true
}

// reloadConfig reads the file again. A load that stops with an error keeps
// the last good bindings, actions and hosts, and reports the error.
func (s *Server) reloadConfig() (int, []config.Diagnostic) {
	s.cfg.mu.Lock()
	path := s.cfg.path
	s.cfg.mu.Unlock()
	if path == "" {
		path = config.Path()
	}
	st := config.Load(path, config.Server)
	s.cfg.mu.Lock()
	s.cfg.path = path
	s.cfg.generation++
	gen := s.cfg.generation
	s.cfg.exists, s.cfg.hash, s.cfg.diags = st.Exists, st.Hash, st.Diagnostics
	old := s.cfg.good
	var oldHosts []config.Host
	if old != nil {
		oldHosts = old.Hosts
	}
	if !st.Failed || old == nil {
		s.cfg.good = st
	} else {
		st.Close()
	}
	s.cfg.stale = s.cfg.good != st
	newHosts := s.cfg.good.Hosts
	hash := s.cfg.hash
	diags := slices.Clone(st.Diagnostics)
	s.cfg.mu.Unlock()
	if old != nil && old != s.cfg.good {
		go old.Close()
	}
	if old != s.cfg.good {
		s.resumeRulesChanged()
	}
	s.Events.Emit("config.keymap_changed", "", "", map[string]any{"generation": gen, "hash": hash})
	if !sameHosts(oldHosts, newHosts) {
		s.configHostsChanged()
	}
	if diags == nil {
		diags = []config.Diagnostic{}
	}
	return gen, diags
}

// ConfigHosts lists the hosts the configuration file declares with rex.host.
func (s *Server) ConfigHosts() []config.Host {
	s.cfg.mu.Lock()
	defer s.cfg.mu.Unlock()
	if s.cfg.good == nil {
		return nil
	}
	return slices.Clone(s.cfg.good.Hosts)
}

// configHostsChanged tells clients the host list changed. The host list
// merges rex.host declarations with the stored hosts.
func (s *Server) configHostsChanged() {
	if hash, err := s.hostsHash(); err == nil {
		s.Events.Emit("hosts.changed", "", "", map[string]string{"hash": hash})
	}
}

func (s *Server) rexConfigReload(ctx context.Context) (any, error) {
	if err := localOnly(ctx, "server.config_reload"); err != nil {
		return nil, err
	}
	gen, diags := s.reloadConfig()
	return struct {
		Generation  int                 `json:"generation"`
		Diagnostics []config.Diagnostic `json:"diagnostics"`
	}{gen, diags}, nil
}

// blockActions lists the block methods bindings can name. A method with
// actions is listed as its actions are.
func blockActions() []config.Action {
	var out []config.Action
	for _, t := range blockTypeList() {
		for _, name := range t.names {
			m := t.methods[name]
			if len(m.actions) > 0 {
				for _, a := range m.actions {
					out = append(out, config.Action{Name: t.creator + "." + a.Name, Kind: "block", Title: a.Title, Description: a.Description, Category: a.Category, Keywords: a.Keywords})
				}
				continue
			}
			out = append(out, config.Action{Name: t.creator + "." + name, Kind: "block", Description: m.Description, Args: m.Input})
		}
	}
	return out
}

func (s *Server) serverActions() config.ServerActions {
	s.cfg.mu.Lock()
	defer s.cfg.mu.Unlock()
	var list []config.Action
	if s.cfg.good != nil {
		for _, a := range s.cfg.good.Actions {
			list = append(list, *a)
		}
	}
	return config.ServerActions{Config: list, Blocks: blockActions()}
}

// RexActions answers rex actions: the actions client offers, or the
// server's own when client is "".
func (s *Server) RexActions(client string) []config.Action {
	if client != "" {
		s.cfg.mu.Lock()
		defer s.cfg.mu.Unlock()
		return slices.Clone(s.cfg.actions[client])
	}
	sa := s.serverActions()
	return append(sa.Config, sa.Blocks...)
}

func (s *Server) rexClientKeymap(caller string, raw json.RawMessage) (any, error) {
	if raw = bytes.TrimSpace(raw); len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage(`{}`)
	}
	var in apitypes.ClientKeymapInput
	var keys map[string]json.RawMessage
	err := json.Unmarshal(raw, &in)
	if err == nil {
		err = json.Unmarshal(raw, &keys)
	}
	if err != nil {
		return nil, &fault{400, "client keymap request: decoding client.keymap input: " + err.Error()}
	}
	if _, ok := keys["client_id"]; ok {
		return nil, &fault{400, `client keymap request: decoding client.keymap input: "client_id" is not accepted: the request always acts as the calling client`}
	}
	if _, ok := keys["bindings"]; ok {
		return nil, &fault{400, `client keymap request: decoding client.keymap input: "bindings" is not accepted: send the client's bindings as layers in defaults`}
	}
	var req config.KeymapRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, &fault{400, "client keymap request: decoding client.keymap input: " + err.Error()}
	}
	server := s.serverActions()
	s.cfg.mu.Lock()
	good, scripts := s.cfg.good, s.cfg.scripts[caller]
	stale, latest := s.cfg.stale, s.cfg.diags
	info := keymapConfig{s.cfg.path, s.cfg.exists, s.cfg.generation, s.InstanceID, s.cfg.hash}
	if s.cfg.path == "" {
		info.Path = config.Path()
	}
	s.cfg.mu.Unlock()
	km, err := config.Resolve(req, good, scripts, server)
	if err != nil {
		return nil, &fault{400, "client keymap request: " + err.Error()}
	}
	if stale {
		km.Diagnostics = append(slices.Clone(latest), km.Diagnostics[len(good.Diagnostics):]...)
	}
	if caller != "" && len(req.Actions) > 0 {
		s.cfg.mu.Lock()
		if s.cfg.actions == nil {
			s.cfg.actions = map[string][]config.Action{}
		}
		s.cfg.actions[caller] = req.Actions
		s.cfg.mu.Unlock()
	}
	type result struct {
		config.Keymap
		Config keymapConfig `json:"config"`
	}
	return result{km, info}, nil
}

// keymapConfig is client.keymap's account of the configuration file, in
// Rex's member order.
type keymapConfig struct {
	Path       string `json:"path"`
	Exists     bool   `json:"exists"`
	Generation int    `json:"generation"`
	InstanceID string `json:"instance_id"`
	Hash       string `json:"hash"`
}

func (s *Server) rexClientSetScript(caller string, raw json.RawMessage) (any, error) {
	// Rex decodes into an unnamed struct, which its errors print.
	var p struct {
		Scripts *[]struct {
			Name   string  `json:"name,omitempty"`
			Source *string `json:"source"`
		} `json:"scripts"`
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, &fault{400, "client script request: decoding client.set_script input: " + err.Error()}
		}
	}
	var keys map[string]json.RawMessage
	_ = json.Unmarshal(raw, &keys)
	_, hasSession := keys["session_id"]
	_, hasClient := keys["client_id"]
	switch {
	case hasClient:
		return nil, &fault{400, `client script request: decoding client.set_script input: "client_id" is not accepted: the request always acts as the calling client`}
	case hasSession:
		return nil, &fault{400, `client script request: decoding client.set_script input: "session_id" is not accepted: a client script applies to every session the client is attached to`}
	case p.Scripts == nil:
		return nil, &fault{400, "client script request: scripts array is required"}
	}
	if caller == "" {
		return nil, &fault{400, "client script request: scripts belong to a client, and this request names none"}
	}
	scripts := make([]config.Script, len(*p.Scripts))
	for i, sc := range *p.Scripts {
		if sc.Source == nil {
			return nil, &fault{400, fmt.Sprintf("client script request: scripts[%d].source is required", i)}
		}
		scripts[i] = config.Script{Name: sc.Name, Source: *sc.Source}
	}
	var st *config.State
	if len(scripts) > 0 {
		var err error
		if st, err = config.LoadScripts(scripts); err != nil {
			return nil, &fault{400, "client script request: " + err.Error()}
		}
	}
	s.cfg.mu.Lock()
	if s.cfg.scripts == nil {
		s.cfg.scripts = map[string]*config.State{}
	}
	old := s.cfg.scripts[caller]
	if st == nil {
		delete(s.cfg.scripts, caller)
	} else {
		s.cfg.scripts[caller] = st
	}
	s.cfg.mu.Unlock()
	if old != nil {
		go old.Close()
	}
	out := map[string]any{}
	if st != nil {
		if len(st.FunctionKeys) > 0 {
			out["bindings"] = st.FunctionKeys
		}
		if len(st.Diagnostics) > 0 {
			out["diagnostics"] = st.Diagnostics
		}
	}
	return out, nil
}

// configClientLeft forgets a client's scripts and actions, and fails the
// requests waiting on it.
func (s *Server) configClientLeft(id string) {
	s.cfg.mu.Lock()
	st := s.cfg.scripts[id]
	delete(s.cfg.scripts, id)
	delete(s.cfg.actions, id)
	delete(s.cfg.nextCall, id)
	var gone []*clientCall
	for key, c := range s.cfg.calls {
		if c.target == id {
			gone = append(gone, c)
			delete(s.cfg.calls, key)
		}
	}
	s.cfg.mu.Unlock()
	for _, c := range gone {
		c.done <- callReply{err: coded("client_unavailable", "the client disconnected before it answered"), from: c}
	}
	if st != nil {
		go st.Close()
	}
}

// clientView finds a connected client's listing.
func (s *Server) clientView(id string) map[string]any {
	for _, c := range s.allClients(ClientQuery{}) {
		if c["client_id"] == id {
			return c
		}
	}
	return nil
}

func clientName(view map[string]any) string {
	var name, version string
	switch info := view["info"].(type) {
	case ClientInfo:
		name, version = info.Name, info.Version
	default:
		b, _ := json.Marshal(info)
		var ci struct{ Name, Version string }
		_ = json.Unmarshal(b, &ci)
		name, version = ci.Name, ci.Version
	}
	return strings.TrimSpace(name + " " + version)
}

func requester(view map[string]any, id string) ClientJSON {
	r := ClientJSON{"client_id": id}
	if view != nil {
		r["info"], r["principal"] = view["info"], view["principal"]
	}
	return r
}

// startCall registers a call that waits for target's client.reply.
func (s *Server) startCall(target string) (string, *clientCall) {
	c := s.startCallWith(target, make(chan callReply, 1), nil)
	return c.id, c
}

// startCallWith registers a call whose reply goes to done.
func (s *Server) startCallWith(target string, done chan callReply, validate func(json.RawMessage) string) *clientCall {
	s.cfg.mu.Lock()
	defer s.cfg.mu.Unlock()
	if s.cfg.calls == nil {
		s.cfg.calls, s.cfg.nextCall = map[string]*clientCall{}, map[string]uint64{}
	}
	s.cfg.nextCall[target]++
	c := &clientCall{target: target, id: strconv.FormatUint(s.cfg.nextCall[target], 10), done: done, validate: validate}
	s.cfg.calls[target+"\x00"+c.id] = c
	return c
}

// endCall stops waiting for a call, reporting whether it was still waiting.
func (s *Server) endCall(c *clientCall) bool {
	s.cfg.mu.Lock()
	defer s.cfg.mu.Unlock()
	key := c.target + "\x00" + c.id
	if s.cfg.calls[key] != c {
		return false
	}
	delete(s.cfg.calls, key)
	return true
}

// emitTo sends an event to one client.
func (s *Server) emitTo(target, typ string, payload any) {
	s.Events.Emit("client.request", "", "", map[string]any{"target": target, "type": typ, "payload": payload})
}

func (s *Server) rexClientReply(caller string, raw json.RawMessage) (any, error) {
	var in apitypes.ClientReplyInput
	var keys map[string]json.RawMessage
	if raw = bytes.TrimSpace(raw); len(raw) > 0 {
		err := json.Unmarshal(raw, &in)
		if err == nil {
			err = json.Unmarshal(raw, &keys)
		}
		if err != nil {
			return nil, &fault{400, "client reply request: decoding client.reply input: " + err.Error()}
		}
	}
	callID := in.CallID
	if callID == "" {
		return nil, &fault{400, "client reply request: call_id is required"}
	}
	result, hasResult := keys["result"]
	hasErr := in.Error != nil
	if hasResult == hasErr {
		return nil, &fault{400, fmt.Sprintf("the reply to call %q must set exactly one of result and error", callID)}
	}
	var reply callReply
	if hasErr {
		e := *in.Error
		if e.Code == "" {
			e.Code = "internal"
		}
		if len(e.Message) > 4096 {
			cut := 4096 - len("…")
			for cut > 0 && !utf8.RuneStart(e.Message[cut]) {
				cut--
			}
			e.Message = e.Message[:cut] + "…"
		}
		reply.err = coded(e.Code, e.Message)
	} else {
		reply.result = result
	}
	s.cfg.mu.Lock()
	c := s.cfg.calls[caller+"\x00"+callID]
	if c != nil && c.validate != nil && reply.result != nil {
		if why := c.validate(reply.result); why != "" {
			s.cfg.mu.Unlock()
			return nil, &fault{400, fmt.Sprintf("the reply to call %q was not accepted: %s", callID, why)}
		}
	}
	if c != nil {
		delete(s.cfg.calls, caller+"\x00"+callID)
	}
	s.cfg.mu.Unlock()
	if c == nil {
		return nil, &fault{404, fmt.Sprintf("no call %q is waiting for a reply: it was never made, was already answered, or timed out", callID)}
	}
	reply.from = c
	c.done <- reply
	return struct{}{}, nil
}

func (s *Server) rexClientPerform(ctx context.Context, caller string, raw json.RawMessage) (any, error) {
	var in apitypes.ClientPerformInput
	if err := rexNetapiStruct("client.perform", raw, &in); err != nil {
		return nil, err
	}
	p := struct {
		Client, Action, Origin, Session, Block string
		Args                                   json.RawMessage
		TimeoutMS                              int
	}{in.ClientID.String(), in.Action, string(in.Origin), in.SessionID.String(), in.BlockID.String(), in.Args, in.TimeoutMS}
	if string(p.Args) == "null" {
		p.Args = nil
	}
	switch {
	case p.Client == "":
		return nil, &fault{400, "client_id is required"}
	case p.Action == "":
		return nil, &fault{400, "action is required"}
	case len(p.Action) > 256:
		return nil, &fault{400, "action must be at most 256 bytes"}
	case p.TimeoutMS < 0:
		return nil, &fault{400, "timeout_ms must not be negative"}
	case len(p.Args) > 0 && bytes.TrimSpace(p.Args)[0] != '{':
		return nil, &fault{400, "args must be a JSON object"}
	}
	view := s.clientView(p.Client)
	if view == nil {
		return nil, &fault{404, "client " + p.Client + " not found"}
	}
	s.cfg.mu.Lock()
	declared, listed := s.cfg.actions[p.Client]
	s.cfg.mu.Unlock()
	if listed && len(declared) > 0 {
		idx := slices.IndexFunc(declared, func(a config.Action) bool { return a.Name == p.Action })
		if idx < 0 {
			return nil, coded("not_supported", fmt.Sprintf("%s does not offer the action %q", clientName(view), p.Action))
		}
		if a := declared[idx]; len(a.Args) > 0 {
			var args any
			if len(p.Args) > 0 {
				_ = json.Unmarshal(p.Args, &args)
			}
			if msg := config.ValidateArgs(a.Args, args); msg != "" {
				return nil, &fault{400, fmt.Sprintf("arguments for %q: %s", p.Action, msg)}
			}
		}
	}
	timeout := 10 * time.Second
	if p.TimeoutMS != 0 {
		timeout = min(time.Duration(p.TimeoutMS)*time.Millisecond, 30*time.Second)
	}
	who := requester(s.clientView(caller), caller)
	performed := func(outcome string, err *codedFault) {
		ev := map[string]any{"action": p.Action, "client_id": p.Client, "outcome": outcome, "requester": who}
		if err != nil {
			ev["error"] = map[string]any{"code": err.code, "message": err.message}
		}
		s.Events.Emit("client.performed", "", "", ev)
	}
	// Requests to one client wait in line.
	s.cfg.mu.Lock()
	if s.cfg.lines == nil {
		s.cfg.lines = map[string]*performLine{}
	}
	line := s.cfg.lines[p.Client]
	if line == nil {
		line = &performLine{turn: make(chan struct{}, 1)}
		s.cfg.lines[p.Client] = line
	}
	if line.waiting >= 16 {
		s.cfg.mu.Unlock()
		err := coded("client_unavailable", clientName(view)+" already has 16 requests waiting")
		performed(err.code, err)
		return nil, err
	}
	line.waiting++
	s.cfg.mu.Unlock()
	defer func() {
		s.cfg.mu.Lock()
		line.waiting--
		s.cfg.mu.Unlock()
	}()
	select {
	case line.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-line.turn }()
	if s.clientView(p.Client) == nil {
		err := coded("client_unavailable", "the client disconnected before it answered")
		performed(err.code, err)
		return nil, err
	}
	callID, call := s.startCall(p.Client)
	// Rex's member order.
	ev := struct {
		CallID    string          `json:"call_id"`
		Action    string          `json:"action"`
		Args      json.RawMessage `json:"args,omitempty"`
		Origin    string          `json:"origin,omitempty"`
		SessionID string          `json:"session_id,omitempty"`
		BlockID   string          `json:"block_id,omitempty"`
		Requester ClientJSON      `json:"requester"`
	}{callID, p.Action, p.Args, p.Origin, p.Session, p.Block, who}
	s.emitTo(p.Client, "client_perform_requested", ev)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-call.done:
		if r.err != nil {
			performed(r.err.code, r.err)
			return nil, r.err
		}
		performed("performed", nil)
		out := struct {
			Result      json.RawMessage `json:"result,omitempty"`
			PerformedBy string          `json:"performed_by"`
		}{PerformedBy: p.Client}
		if t := bytes.TrimSpace(r.result); len(t) > 0 && string(t) != "null" {
			out.Result = t
		}
		return out, nil
	case <-timer.C:
		s.endCall(call)
		err := coded("timeout", fmt.Sprintf("%s did not answer within %s", clientName(view), timeout))
		performed(err.code, err)
		return nil, err
	case <-ctx.Done():
		s.endCall(call)
		return nil, ctx.Err()
	}
}

// remoteCall asks the calling client to make a call on another server for a
// running action, and waits up to ten seconds for its client.reply.
func (s *Server) remoteCall(ctx context.Context, caller, serverID, method string, args any) (any, error) {
	callID, call := s.startCall(caller)
	s.emitTo(caller, "client_call_requested", struct {
		CallID string `json:"call_id"`
		Server string `json:"server"`
		Method string `json:"method"`
		Args   any    `json:"args"`
	}{callID, serverID, method, args})
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case r := <-call.done:
		if r.err != nil {
			return nil, errors.New(r.err.message)
		}
		var v any
		if len(r.result) > 0 {
			_ = json.Unmarshal(r.result, &v)
		}
		return v, nil
	case <-timer.C:
		s.endCall(call)
		return nil, errors.New("the client did not make the call within 10s")
	case <-ctx.Done():
		s.endCall(call)
		return nil, ctx.Err()
	}
}

func (s *Server) rexClientAction(ctx context.Context, caller string, raw json.RawMessage) (any, error) {
	bad := func(format string, a ...any) error {
		return &fault{400, "client action request: " + fmt.Sprintf(format, a...)}
	}
	var in apitypes.ClientActionInput
	if raw = bytes.TrimSpace(raw); len(raw) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, bad("decoding client.action input: %s", err)
		}
	}
	var p struct {
		Action, Origin, Session, Block, Server string
		Args                                   json.RawMessage
	}
	p.Action, p.Origin, p.Session, p.Block, p.Server, p.Args = in.Action, string(in.Origin), in.SessionID.String(), in.BlockID.String(), in.Server, in.Args
	if string(p.Args) == "null" {
		p.Args = nil
	}
	switch {
	case p.Action == "":
		return nil, bad("action is required")
	case len(p.Args) > 0 && bytes.TrimSpace(p.Args)[0] != '{':
		return nil, bad("args must be a JSON object")
	case p.Origin == "script":
		return nil, bad("origin \"script\" is reserved for actions called with rex.invoke")
	}
	names := map[string]string{}
	var serverNames []string
	for i, sv := range in.Servers {
		switch {
		case sv.Name == "":
			return nil, bad("servers[%d] has no name", i)
		case sv.ID == "":
			return nil, bad("servers[%d] has no id", i)
		case names[sv.Name] != "":
			return nil, bad("servers[%d] has the same name as another server", i)
		}
		names[sv.Name] = sv.ID
		serverNames = append(serverNames, sv.Name)
	}
	if p.Server != "" && names[p.Server] == "" {
		return nil, bad("server %q is not in servers", p.Server)
	}
	blockAction := strings.Contains(p.Action, ".")
	if p.Session == "" && p.Block != "" && !blockAction {
		return nil, bad("block_id requires session_id")
	}
	if p.Server == "" && p.Session != "" {
		if err := s.SessionExists(p.Session); err != nil {
			return nil, err
		}
	}
	if blockAction {
		return s.rexBlockAction(ctx, p.Action, p.Args, p.Session, p.Block, p.Server)
	}
	s.cfg.mu.Lock()
	st := s.cfg.good
	s.cfg.mu.Unlock()
	if st.FindAction(p.Action) == nil {
		return nil, &fault{404, fmt.Sprintf("the configuration file defines no action %q", p.Action)}
	}
	block := p.Block
	if p.Server == "" && p.Session != "" && block == "" {
		block = s.focusedBlock(p.Session)
	}
	origin := p.Origin
	if origin != "key" && origin != "palette" {
		origin = "api"
	}
	var args map[string]any
	if len(p.Args) > 0 {
		_ = json.Unmarshal(p.Args, &args)
	}
	run := config.Run{Session: p.Session, Block: block, Client: caller, Origin: origin, Server: p.Server, Servers: serverNames, Prompt: s.prompt,
		Call: func(ctx context.Context, server, method string, args any) (any, error) {
			if server == "" {
				server = p.Server
			}
			if server != "" {
				return s.remoteCall(ctx, caller, names[server], method, args)
			}
			return s.luaCall(caller)(ctx, "", method, args)
		}}
	res, err := st.Invoke(ctx, p.Action, args, run)
	switch {
	case errors.Is(err, config.ErrNotFound):
		return nil, &fault{404, fmt.Sprintf("the configuration file defines no action %q", p.Action)}
	case errors.Is(err, config.ErrReloaded):
		return nil, &fault{409, fmt.Sprintf("action %q stopped because the configuration file was reloaded", p.Action)}
	case errors.Is(err, context.DeadlineExceeded):
		return nil, coded("timeout", fmt.Sprintf("action %q ran longer than %s", p.Action, config.ActionTimeout))
	case err != nil:
		return nil, coded("internal", err.Error())
	}
	out := &ActionResult{ClientActions: res.Queue}
	if res.Present {
		out.Result, _ = json.Marshal(res.Value)
	}
	return out, nil
}

// focusedBlock is the focused block of a session's active window.
func (s *Server) focusedBlock(sid string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	i := s.tree.findSession(sid)
	if i < 0 {
		return ""
	}
	se := &s.tree.Sessions[i]
	if w := se.activeWindow(); w >= 0 {
		return se.Windows[w].focusedBlock()
	}
	return ""
}

// rexBlockAction runs a block method named after its creator.
func (s *Server) rexBlockAction(ctx context.Context, name string, args json.RawMessage, session, block, server string) (any, error) {
	if server != "" {
		return nil, &fault{400, fmt.Sprintf("block action %q cannot be performed for a session on server %q: perform it on that server", name, server)}
	}
	method, ok := strings.CutPrefix(name, "com.superlogical.terminal.")
	if !ok {
		creator := name[:strings.LastIndex(name, ".")]
		return nil, &fault{404, fmt.Sprintf("the server cannot perform %q because no block type is named %q (client actions are performed by the client)", name, creator)}
	}
	if _, ok := blockAPI(terminalCreator).methods[method]; !ok {
		return nil, &fault{404, fmt.Sprintf("block type %q has no action or method %q", "com.superlogical.terminal", method)}
	}
	if session == "" {
		return nil, &fault{400, fmt.Sprintf("client action request: session_id is required for block action %q", name)}
	}
	if block == "" {
		if block = s.focusedBlock(session); block == "" {
			return nil, &fault{409, "session " + session + " has no focused block"}
		}
	}
	s.mu.RLock()
	aux := s.auxLocked(session, block)
	s.mu.RUnlock()
	if aux != nil {
		return nil, &fault{409, fmt.Sprintf("action %q is for %s blocks, but block %s is a %s block", name, terminalCreator, block, aux.creator())}
	}
	if _, _, _, err := s.rexBlock(rexBlockRef{session, block}, false); err == noBlock {
		return nil, &codedFault{404, "not_found", "block not found: " + block}
	}
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	payload, _ := json.Marshal(map[string]any{"session_id": session, "block_id": block, "args": args})
	v, err := s.RexCall(ctx, "", name, payload)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return &ActionResult{Result: b, ClientActions: []config.ClientAction{}}, nil
}

// rexResolveClients resolves client targets by ID, label or ID suffix. An
// empty query is the default client: the app connected most recently.
func (s *Server) rexResolveClients(queries []string) any {
	var targets, apps []rexTarget
	for _, v := range s.allClients(ClientQuery{}) {
		b, _ := json.Marshal(v["info"])
		var info struct{ Kind, Name, Version, Label string }
		_ = json.Unmarshal(b, &info)
		id, _ := v["client_id"].(string)
		t := rexTarget{Kind: "client", ClientID: id, Label: info.Label, Where: strings.TrimSpace(info.Name + " " + info.Version)}
		targets = append(targets, t)
		if info.Kind == "app" {
			apps = append(apps, t)
		}
	}
	results := make([]rexLookup, len(queries))
	for i, q := range queries {
		if strings.TrimSpace(q) != "" {
			results[i] = rexNamedTargets(q, targets)
			continue
		}
		if len(apps) == 0 {
			results[i] = rexLookup{Query: q, Status: "not_found", Reason: "no app client is connected"}
			continue
		}
		if len(apps) > 1 {
			results[i] = rexLookup{Query: q, Status: "ambiguous", Reason: "multiple app clients are connected", Candidates: apps}
			continue
		}
		results[i] = rexMatches(q, apps)
	}
	return map[string]any{"results": results}
}

// rexClientInspect answers client.inspect over HTTP, where any connected
// client can be named.
func (s *Server) rexClientInspect(raw json.RawMessage) (any, error) {
	var p struct {
		Client string `json:"client_id"`
	}
	if err := rexDecodeNull(raw, &p); err != nil {
		return nil, err
	}
	if p.Client == "" || !strings.HasPrefix(p.Client, "client:") {
		return nil, &fault{400, "decoding client.inspect input: client_id is required"}
	}
	view := s.clientView(p.Client)
	if view == nil {
		return nil, &fault{404, "client " + p.Client + " not found"}
	}
	out := map[string]any{"client": ClientJSON(view)}
	if actions := s.RexActions(p.Client); len(actions) > 0 {
		out["actions"] = actions
	}
	return out, nil
}

// ActionResult is client.action's result. The control connection fills in
// OrderedAfter.
type ActionResult struct {
	Result        json.RawMessage       `json:"result,omitempty"`
	ClientActions []config.ClientAction `json:"client_actions"`
	OrderedAfter  string                `json:"ordered_after,omitempty"`
}

// luaCall makes the configuration file's API calls on this server, as the
// client the Lua runs for.
func (s *Server) luaCall(caller string) func(ctx context.Context, server, method string, args any) (any, error) {
	return func(ctx context.Context, _, method string, args any) (any, error) {
		raw, err := json.Marshal(args)
		if err != nil {
			return nil, err
		}
		v, err := s.RexCall(WithDataClient(ctx, caller), caller, method, raw)
		if err != nil {
			return nil, err
		}
		// Hand Lua plain JSON values.
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		var out any
		err = json.Unmarshal(b, &out)
		return out, err
	}
}
