package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"strings"

	rtunnel "github.com/lockwo/openrex/internal/rextypes/tunnel"
)

// Blocks other than terminals: the fs block that rex cp copies through, the
// tunnel blocks that rex forward relays connections through, and the
// onboarding block that holds a client's setup walkthrough. Like
// terminals, they sit in windows and floating layers or stay detached, and
// the session tree keeps their records (block.Flavor). Their live state
// lives here. They end with block.close, with their window or session, or
// with the server. A restored server starts the saved onboarding and tunnel
// blocks again, tunnels unowned; fs blocks are lost.

const (
	fsCreator         = "com.superlogical.fs"
	tunnelCreator     = "com.superlogical.tunnel"
	onboardingCreator = "com.superlogical.onboarding"
	fsFlavor          = fsCreator + ".fs"
	onboardingFlavor  = onboardingCreator + ".onboarding"
	dialFlavor        = tunnelCreator + ".dial"
	listenFlavor      = tunnelCreator + ".listen"
	// BytesProtocol is the data subprotocol that carries raw bytes in both
	// directions, each ending with an empty message.
	BytesProtocol = "rex.data.bytes.v1"
)

type auxBlock struct {
	id, session, flavor string
	fs                  *fsBlock
	tun                 *tunnel
	onb                 *onboarding
}

func (b *auxBlock) creator() string { return b.flavor[:strings.LastIndex(b.flavor, ".")] }

func (b *auxBlock) close() {
	if b.fs != nil {
		b.fs.close()
	}
	if b.tun != nil {
		b.tun.close()
	}
}

type auxState struct {
	blocks    map[string]*auxBlock // Guarded by Server.mu.
	downloads map[downloadKey]*pendingDownload
	uploads   map[downloadKey]*pendingUpload
	batches   map[string]*uploadBatch
	noFS      bool
	tickets   func(client, session, block, ref, protocol string) (string, int, error)
}

// DisableFS leaves the fs block out, as server run --no-fs does: rex cp
// cannot copy to or from this machine.
func (s *Server) DisableFS() { s.aux.noFS = true }

// UseDataTickets lets blocks issue data tickets for streams they begin
// themselves, such as a copy's. The native control handler issues them.
func (s *Server) UseDataTickets(issue func(client, session, block, ref, protocol string) (string, int, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aux.tickets = issue
}

// ByteConn is a rex.data.bytes.v1 stream as a block sees it: Read returns
// the client's bytes and io.EOF at its end marker, Write sends bytes, and
// CloseWrite sends the end marker.
type ByteConn interface {
	io.Reader
	io.Writer
	CloseWrite() error
}

// StreamClose is how a data stream ends other than with ok: the WebSocket
// close status and reason the client sees.
type StreamClose struct {
	Code   int
	Reason string
}

func (e *StreamClose) Error() string { return e.Reason }

var (
	errStreamCanceled = &StreamClose{1001, "data provider canceled"}
	errStreamRule     = &StreamClose{4006, "data stream broke a rule"}
	errStreamRef      = &StreamClose{1008, "data reference not found"}
	// A tunnel answers a stream it has no connection for as unavailable.
	errStreamUnavailable = &StreamClose{1008, "data provider unavailable"}
)

// ServeBytes runs the block's rex.data.bytes.v1 stream named ref for client
// over conn. It returns nil once the stream ended with ok, or a
// *StreamClose. The caller closes conn as the result says.
func (s *Server) ServeBytes(ctx context.Context, client, sessionID, blockID, ref string, conn ByteConn) error {
	s.mu.RLock()
	b := s.auxLocked(sessionID, blockID)
	s.mu.RUnlock()
	switch {
	case b == nil && strings.HasPrefix(ref, "upload:"):
		return s.serveTerminalUpload(ctx, client, sessionID, blockID, ref, conn)
	case b == nil:
		return s.serveDownload(ctx, client, sessionID, blockID, ref, conn)
	case b.fs != nil:
		return b.fs.serve(ctx, client, ref, conn)
	case b.onb != nil:
		return errStreamRef
	default:
		return b.tun.serve(ctx, client, ref, conn)
	}
}

// auxLocked finds a non-terminal block of a session. A block that an
// undoable close holds is out of sight.
func (s *Server) auxLocked(sid, bid string) *auxBlock {
	b := s.aux.blocks[bid]
	if b == nil || b.session != sid {
		return nil
	}
	if i := s.tree.findSession(sid); i < 0 || s.tree.Sessions[i].placedWindow(bid) < 0 && s.tree.Sessions[i].detachedIndex(bid) < 0 {
		return nil
	}
	return b
}

// blockRecordLocked finds a block of session sid in the tree: its record
// and the window holding it, empty for a detached block.
func (s *Server) blockRecordLocked(sid, bid string) (block, string, bool) {
	i := s.tree.findSession(sid)
	if i < 0 {
		return block{}, "", false
	}
	se := &s.tree.Sessions[i]
	if j := se.placedWindow(bid); j >= 0 {
		w := &se.Windows[j]
		return w.Blocks[slices.IndexFunc(w.Blocks, func(b block) bool { return b.ID == bid })], w.ID, true
	}
	if k := se.detachedIndex(bid); k >= 0 {
		return se.Detached[k], "", true
	}
	return block{}, "", false
}

// auxFlavor reports whether a non-terminal creator makes flavor here.
func (s *Server) auxFlavor(flavor string) bool {
	return flavor == fsFlavor && !s.aux.noFS || flavor == dialFlavor || flavor == listenFlavor || flavor == onboardingFlavor
}

// startAuxLocked starts a non-terminal block. Its record joins the tree
// separately. The caller holds s.mu.
func (s *Server) startAuxLocked(sid, id, flavor string, options json.RawMessage) (*auxBlock, error) {
	b := &auxBlock{id: id, session: sid, flavor: flavor}
	var err error
	switch flavor {
	case onboardingFlavor:
		b.onb, err = newOnboarding(options)
	case fsFlavor:
		b.fs, err = newFSBlock(options)
	default:
		notify := func(event string, payload any) { s.Events.Emit("tunnel."+event, b.session, b.id, payload) }
		owner := func() string {
			s.mu.RLock()
			defer s.mu.RUnlock()
			return s.blockOwnerLocked(b.id)
		}
		b.tun, err = newTunnel(strings.TrimPrefix(flavor, tunnelCreator+"."), sid, id, options, owner, notify)
	}
	if err != nil {
		return nil, err
	}
	if s.aux.blocks == nil {
		s.aux.blocks = make(map[string]*auxBlock)
	}
	s.aux.blocks[id] = b
	return b, nil
}

// restoreAuxLocked starts a saved non-terminal block again.
func (s *Server) restoreAuxLocked(sid string, b block) error {
	if b.Flavor == fsFlavor {
		return errors.New("fs blocks are not restored")
	}
	_, err := s.startAuxLocked(sid, b.ID, b.Flavor, b.Options)
	return err
}

// auxRecord is the tree's record of a non-terminal block. A restart
// starts it again from its options.
func auxRecord(id, label, flavor string, options json.RawMessage) block {
	if len(bytes.TrimSpace(options)) == 0 || string(bytes.TrimSpace(options)) == "null" {
		options = nil
	}
	return block{ID: id, Label: label, Flavor: flavor, Options: options}
}

// dropAuxLocked ends a non-terminal block whose record left the tree. Its
// listeners and streams stop at once.
func (s *Server) dropAuxLocked(id string) {
	if b := s.aux.blocks[id]; b != nil {
		delete(s.aux.blocks, id)
		b.close()
	}
}

// auxCreatedLocked finishes a new non-terminal block once it is published
// and owned: a tunnel learns its owner, and a session has one forwarded
// agent, so the newest replaces the others.
func (s *Server) auxCreatedLocked(b *auxBlock) {
	if b.tun == nil {
		return
	}
	b.tun.owned(s.blockOwnerLocked(b.id))
	if !b.tun.info_.SSHAgent {
		return
	}
	for _, other := range s.aux.blocks {
		if other != b && other.session == b.session && other.tun != nil && other.tun.info_.SSHAgent && s.auxLocked(other.session, other.id) != nil {
			if _, err := s.unpublish("blocks", other.id, recentFocus); err != nil {
				log.Printf("closing replaced agent block %s: %v", other.id, err)
			}
		}
	}
}

// closeAuxAll ends every non-terminal block, as the server stops.
func (s *Server) closeAuxAll() {
	s.mu.Lock()
	blocks := s.aux.blocks
	s.aux.blocks = nil
	s.mu.Unlock()
	for _, b := range blocks {
		b.close()
	}
}

// rexAuxCall answers the calls that concern non-terminal blocks, and adds
// them to the answers that list blocks and creators. handled is false for
// every other call.
func (s *Server) rexAuxCall(ctx context.Context, caller, name string, raw json.RawMessage) (any, bool, error) {
	var ref struct {
		SessionID string          `json:"session_id"`
		BlockID   string          `json:"block_id"`
		Method    string          `json:"method"`
		Args      json.RawMessage `json:"args"`
		Flavor    string          `json:"flavor"`
	}
	peek := func() bool { return json.Unmarshal(raw, &ref) == nil }
	find := func() *auxBlock {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.auxLocked(ref.SessionID, ref.BlockID)
	}
	switch {
	case name == "com.superlogical.terminal.download_begin" || name == "com.superlogical.terminal.upload_begin":
		var p struct {
			rexBlockRef
			Args json.RawMessage `json:"args"`
		}
		if err := rexDecode(raw, &p); err != nil {
			return nil, true, err
		}
		begin := s.terminalDownloadBegin
		if strings.HasSuffix(name, ".upload_begin") {
			begin = s.terminalUploadBegin
		}
		v, err := begin(caller, p.rexBlockRef, p.Args)
		return v, true, err
	case strings.HasPrefix(name, fsCreator+".") || strings.HasPrefix(name, tunnelCreator+".") || strings.HasPrefix(name, onboardingCreator+"."):
		if err := rexDecode(raw, &struct {
			SessionID string          `json:"session_id"`
			BlockID   string          `json:"block_id"`
			Args      json.RawMessage `json:"args"`
		}{}); err != nil || !peek() {
			return nil, true, err
		}
		b := find()
		if b == nil {
			if _, _, _, err := s.rexBlock(rexBlockRef{ref.SessionID, ref.BlockID}, false); err != nil {
				return nil, true, err
			}
			creator := name[:strings.LastIndex(name, ".")]
			return nil, true, &fault{409, fmt.Sprintf("block %s was not made by %s", ref.BlockID, creator)}
		}
		method := name[strings.LastIndex(name, ".")+1:]
		if !strings.HasPrefix(name, b.creator()+".") {
			return nil, true, &fault{409, fmt.Sprintf("block %s was not made by %s", ref.BlockID, name[:strings.LastIndex(name, ".")])}
		}
		v, err := s.auxMethod(ctx, caller, b, method, ref.Args)
		return v, true, err
	case name == "block.method":
		if !peek() {
			return nil, false, nil
		}
		b := find()
		if b == nil {
			begin := s.terminalDownloadBegin
			switch ref.Method {
			case "download_begin":
			case "upload_begin":
				begin = s.terminalUploadBegin
			default:
				return nil, false, nil
			}
			v, err := begin(caller, rexBlockRef{ref.SessionID, ref.BlockID}, ref.Args)
			return v, true, err
		}
		v, err := s.auxMethod(ctx, caller, b, ref.Method, ref.Args)
		return v, true, err
	case name == "session.new_block":
		if !peek() || !s.auxFlavor(ref.Flavor) {
			return nil, false, nil
		}
		v, err := s.rexNewAuxBlock(caller, raw)
		return v, true, err
	}
	return nil, false, nil
}

func (s *Server) auxMethod(ctx context.Context, caller string, b *auxBlock, method string, args json.RawMessage) (any, error) {
	missing := &codedFault{404, "method_not_found", fmt.Sprintf("method not found: %q", method)}
	if len(args) == 0 || string(args) == "null" {
		args = json.RawMessage(`{}`)
	}
	switch {
	case b.fs != nil && (method == "download_begin" || method == "upload_begin"):
		s.mu.RLock()
		issue := s.aux.tickets
		s.mu.RUnlock()
		if issue == nil {
			return nil, &fault{501, "data streams need the Rex control socket"}
		}
		ticket := func(ref string) (string, int, error) { return issue(caller, b.session, b.id, ref, BytesProtocol) }
		if method == "download_begin" {
			return b.fs.downloadBegin(caller, args, ticket)
		}
		return b.fs.uploadBegin(caller, args, ticket)
	case b.onb != nil && (method == "state" || method == "set_step"):
		return b.onb.call(method, args, func(payload any) { s.Events.Emit("onboarding.step_changed", b.session, b.id, payload) })
	case b.tun != nil && method == "info":
		if err := rexBlockArgs(tunnelCreator, method, args, &rtunnel.InfoReq{}); err != nil {
			return nil, err
		}
		return b.tun.info(), nil
	}
	return nil, missing
}

func (s *Server) rexNewAuxBlock(caller string, raw json.RawMessage) (any, error) {
	var p NewBlockInput
	if _, err := rexSessionArgs("session.new_block", raw, &p); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, unavailable
	}
	i, err := s.blockSession(p.SessionID)
	if err != nil {
		return nil, err
	}
	se := &s.tree.Sessions[i]
	label := string(p.Label)
	if label == "" {
		label = p.Flavor[strings.LastIndex(p.Flavor, ".")+1:]
	}
	b, err := s.startAuxLocked(se.ID, newID("block"), p.Flavor, p.Options)
	if err != nil {
		return nil, wrapCreate(p.Flavor, err)
	}
	next := s.tree.branch(i, -1)
	se = &next.Sessions[i]
	se.Detached = append(slices.Clip(se.Detached), auxRecord(b.id, label, p.Flavor, p.Options))
	if err := s.save(next); err != nil {
		s.dropAuxLocked(b.id)
		return nil, fmt.Errorf("saving layout: %w", err)
	}
	s.tree = next
	s.Events.Emit("block.created", se.ID, b.id, ids{Session: se.ID, Block: b.id})
	s.claimCreatedLocked(se.ID, b.id, caller)
	s.auxCreatedLocked(b)
	return map[string]any{"block_id": b.id, "revision": se.Revision}, nil
}

// savedTunnel is a tunnel block as layouts saved before non-terminal
// blocks joined the session tree kept it.
type savedTunnel struct {
	ID      string          `json:"id"`
	Session string          `json:"session_id"`
	Flavor  string          `json:"flavor"`
	Label   string          `json:"label"`
	Options json.RawMessage `json:"options,omitempty"`
}

// wrapCreate names the flavor in a creation error, keeping its status.
func wrapCreate(flavor string, err error) error {
	msg := fmt.Sprintf("creating %q: %v", flavor, err)
	if c, ok := err.(*codedFault); ok {
		return &codedFault{c.status, c.code, msg}
	}
	if f, ok := err.(*fault); ok {
		return &fault{f.code, msg}
	}
	return &fault{400, msg}
}
