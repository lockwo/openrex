package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/lockwo/openrex/internal/apitypes"
)

// A block has at most one owner, a client attached to its session. When the
// attached clients want different things for a block, such as a terminal's
// size, the block follows its owner. Ownership lasts only as long as the
// clients do, so it is never saved.

type ownerClaim struct {
	client string
	take   bool
	seq    uint64
}

type blockOwner struct {
	owner string
	// Every client in line for the block, the owner included. When the owner
	// lets go, the block passes to the connected claimant that claimed it
	// last, any take ahead of every request.
	line []ownerClaim
	// lost is an owner whose connection dropped and kept the owner the block
	// passed to then. The lost owner gets the block back when it reconnects,
	// unless its owner has changed since.
	lost, kept string
}

type clientState struct {
	sessions map[string]bool // Explicit attachments only, not attach_all.
	lost     bool
}

// ownership is guarded by Server.mu.
type ownership struct {
	clients map[string]*clientState
	blocks  map[string]*blockOwner
	seq     uint64
}

// ownerChange is the payload of block.owner_changed.
type ownerChange struct {
	Block    string `json:"block_id"`
	Owner    string `json:"owner,omitempty"`
	Previous string `json:"previous,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// callerOf names the client making a request: the control connection's
// client, or the HTTP client named by its headers.
func callerOf(ctx context.Context, clientID string) string {
	if clientID != "" {
		return clientID
	}
	if id, _ := ctx.Value(dataClientKey{}).(string); id != "" {
		return id
	}
	id, _ := ctx.Value(httpClientKey{}).(string)
	return id
}

func (s *Server) clientLocked(id string) *clientState {
	if s.own.clients == nil {
		s.own.clients = make(map[string]*clientState)
	}
	c := s.own.clients[id]
	if c == nil {
		c = &clientState{sessions: make(map[string]bool)}
		s.own.clients[id] = c
	}
	return c
}

// attachedLocked reports whether a client attached to the session with
// session.attach, session.bootstrap or an HTTP session header.
func (s *Server) attachedLocked(client, sid string) bool {
	c := s.own.clients[client]
	return client != "" && c != nil && c.sessions[sid]
}

func (s *Server) connectedLocked(client string) bool {
	c := s.own.clients[client]
	return c != nil && !c.lost
}

// blockOwnerLocked names a block's owner, or "".
func (s *Server) blockOwnerLocked(id string) string {
	if o := s.own.blocks[id]; o != nil {
		return o.owner
	}
	return ""
}

// BlockOwner names a block's owner, or "".
func (s *Server) BlockOwner(id string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.blockOwnerLocked(id)
}

// forgetOwnerLocked drops a block's ownership without an event: Rex announces
// no owner change when a block closes or leaves its session.
func (s *Server) forgetOwnerLocked(id string) {
	delete(s.own.blocks, id)
	if t := s.live[id]; t != nil {
		t.followOwner("")
	}
}

func (o *blockOwner) successor(s *Server) string {
	best := -1
	for k, c := range o.line {
		if !s.connectedLocked(c.client) {
			continue
		}
		if best < 0 || c.take && !o.line[best].take || c.take == o.line[best].take && c.seq > o.line[best].seq {
			best = k
		}
	}
	if best < 0 {
		return ""
	}
	return o.line[best].client
}

func (s *Server) setOwnerLocked(id string, o *blockOwner, owner, reason string, changes *[]ownerChange) {
	if o.owner == owner {
		return
	}
	*changes = append(*changes, ownerChange{id, owner, o.owner, reason})
	o.owner = owner
	if t := s.live[id]; t != nil {
		t.followOwner(owner)
	} else if b := s.aux.blocks[id]; b != nil && b.tun != nil {
		b.tun.owned(owner)
	}
}

// followOwner records the block's owner and applies the size and theme it
// last asked for. Other clients' requests wait until they own the block.
func (t *terminal) followOwner(owner string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.owner = owner
	if d, ok := t.data.desired[owner]; ok && owner != "" {
		w, h := t.data.cell()
		_ = t.resizeLocked(d.Columns, d.Rows, w, h)
	}
	if th, ok := t.themes[owner]; ok && owner != "" && th != t.theme {
		_ = t.useThemeLocked(th)
	}
}

// claimLocked puts the client in line for a block. A take, or a claim on a
// block without an owner, makes it the owner at once.
func (s *Server) claimLocked(id, client string, take bool, reason string, changes *[]ownerChange) {
	if s.own.blocks == nil {
		s.own.blocks = make(map[string]*blockOwner)
	}
	o := s.own.blocks[id]
	if o == nil {
		o = &blockOwner{}
		s.own.blocks[id] = o
	}
	o.line = slices.DeleteFunc(o.line, func(c ownerClaim) bool { return c.client == client })
	s.own.seq++
	o.line = append(o.line, ownerClaim{client, take, s.own.seq})
	if take || o.owner == "" {
		s.setOwnerLocked(id, o, client, reason, changes)
	}
}

// releaseLocked takes the client out of line for a block. An owner's block
// passes to the next connected client in line, or to no one.
func (s *Server) releaseLocked(id, client, reason string, changes *[]ownerChange) {
	o := s.own.blocks[id]
	if o == nil {
		return
	}
	o.line = slices.DeleteFunc(o.line, func(c ownerClaim) bool { return c.client == client })
	if o.lost == client {
		o.lost, o.kept = "", ""
	}
	if o.owner == client {
		s.setOwnerLocked(id, o, o.successor(s), reason, changes)
	}
	if o.owner == "" && len(o.line) == 0 && o.lost == "" {
		delete(s.own.blocks, id)
	}
}

// publishOwnersLocked announces owner changes in a session. session.view
// shows owners, so a change to a block in a window also bumps the revision.
func (s *Server) publishOwnersLocked(sid string, changes []ownerChange) {
	if len(changes) == 0 {
		return
	}
	i := s.tree.findSession(sid)
	placed := false
	for _, c := range changes {
		s.Events.Emit("block.owner_changed", sid, c.Block, c)
		if i >= 0 && s.tree.Sessions[i].placedWindow(c.Block) >= 0 {
			placed = true
		}
	}
	if placed {
		// Ownership isn't saved. The revision reaches disk with the next
		// layout change.
		next := s.tree.branch(i, -1)
		next.Sessions[i].Revision++
		s.tree = next
		s.emitViewChanged(&next.Sessions[i])
	}
}

// claimCreatedLocked makes an attached creator the owner of a block it just
// created. The creation's own view change covers it. A creator that asked
// for a starting size wants that size, attached or not, as in Rex.
func (s *Server) claimCreatedLocked(sid, block, client string) {
	if t := s.live[block]; t != nil && client != "" {
		t.desireCreatedSize(client)
	}
	if !s.attachedLocked(client, sid) {
		return
	}
	var changes []ownerChange
	s.claimLocked(block, client, true, "create", &changes)
	for _, c := range changes {
		s.Events.Emit("block.owner_changed", sid, c.Block, c)
	}
}

// sessionBlockIDs lists every placed and detached block of a session by ID.
func (se *session) blockIDs() []string {
	var list []string
	for _, w := range se.Windows {
		for _, b := range w.Blocks {
			list = append(list, b.ID)
		}
	}
	for _, b := range se.Detached {
		list = append(list, b.ID)
	}
	slices.Sort(list)
	return list
}

type rexBlockOwner struct {
	Block string `json:"block_id"`
	Owner string `json:"owner,omitempty"`
}

// OwnBlockInput and DisownBlockInput name the arguments of
// session.own_block and session.disown_block in decoding errors.
type OwnBlockInput struct {
	SessionID string                `json:"session_id"`
	BlockIDs  []apitypes.BlockID    `json:"block_ids"`
	Mode      apitypes.BlockOwnMode `json:"mode"`
}

type DisownBlockInput struct {
	SessionID string             `json:"session_id"`
	BlockIDs  []apitypes.BlockID `json:"block_ids"`
}

// rexOwnBlocks answers session.own_block and session.disown_block.
func (s *Server) rexOwnBlocks(caller, name string, raw json.RawMessage) (any, error) {
	var p OwnBlockInput
	var err error
	if name == "session.own_block" {
		_, err = rexSessionArgs(name, raw, &p)
	} else {
		var d DisownBlockInput
		_, err = rexSessionArgs(name, raw, &d)
		p.SessionID, p.BlockIDs = d.SessionID, d.BlockIDs
	}
	if err != nil {
		return nil, err
	}
	var want []string
	for _, id := range p.BlockIDs {
		if v := id.String(); v != "" && !slices.Contains(want, v) {
			want = append(want, v)
		}
	}
	take := true
	if name == "session.own_block" {
		switch p.Mode {
		case "take", "":
		case "request":
			take = false
		default:
			return nil, &fault{400, fmt.Sprintf("unknown mode %q: expected \"take\" or \"request\"", p.Mode)}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.blockSession(p.SessionID)
	if err != nil {
		return nil, err
	}
	se := &s.tree.Sessions[i]
	if !s.attachedLocked(caller, se.ID) {
		return nil, &fault{400, "the caller must be a client attached to the session"}
	}
	all := se.blockIDs()
	if len(want) == 0 {
		want = all
	}
	for _, id := range want {
		if _, found := slices.BinarySearch(all, id); !found {
			return nil, &fault{400, "block " + id + " is not in the session"}
		}
	}
	var changes []ownerChange
	for _, id := range want {
		if name == "session.disown_block" {
			s.releaseLocked(id, caller, "disown", &changes)
		} else {
			reason := "take"
			if !take {
				reason = "request"
			}
			s.claimLocked(id, caller, take, reason, &changes)
		}
	}
	s.publishOwnersLocked(se.ID, changes)
	out := make([]rexBlockOwner, len(want))
	for k, id := range want {
		out[k] = rexBlockOwner{id, s.blockOwnerLocked(id)}
	}
	return map[string][]rexBlockOwner{"blocks": out}, nil
}

// ClientAttached records an explicit attachment: session.attach,
// session.bootstrap, or an HTTP client's session header.
func (s *Server) ClientAttached(client, sid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clientLocked(client).sessions[sid] = true
}

// ClientDetached releases what a client held in a session it leaves: like
// Rex, its blocks pass on, then its held closes there are freed. Call it
// before announcing client_disconnected.
func (s *Server) ClientDetached(client, sid string) {
	s.mu.Lock()
	c := s.own.clients[client]
	if c == nil || !c.sessions[sid] {
		s.mu.Unlock()
		return
	}
	delete(c.sessions, sid)
	s.releaseClientLocked(client, sid, "disconnect")
	freed := s.freeHoldsLocked(func(h *closeHold) bool { return h.client == client && h.session == sid && h.kind != holdSession })
	s.mu.Unlock()
	s.retireHeld(freed)
}

// ClientLeft releases everything a departed client held: its held closes,
// hidden sessions included, and its blocks in every session.
func (s *Server) ClientLeft(client string) {
	s.mu.Lock()
	freed := s.freeHoldsLocked(func(h *closeHold) bool { return h.client == client })
	// A client can own blocks in a session it no longer attaches to, such
	// as one that came back from an undone destroy.
	delete(s.own.clients, client)
	for _, sid := range s.tree.sessionIDs() {
		s.releaseClientLocked(client, sid, "disconnect")
	}
	delete(s.undo.stacks, client)
	delete(s.undo.restored, client)
	s.mu.Unlock()
	s.retireHeld(freed)
	s.configClientLeft(client)
}

// sessionIDs lists the sessions in session.list order.
func (l layout) sessionIDs() []string {
	list := make([]string, len(l.Sessions))
	for i, se := range l.Sessions {
		list[i] = se.ID
	}
	return list
}

func (s *Server) releaseClientLocked(client, sid, reason string) {
	i := s.tree.findSession(sid)
	if i < 0 {
		return
	}
	var changes []ownerChange
	for _, id := range s.tree.Sessions[i].blockIDs() {
		s.releaseLocked(id, client, reason, &changes)
	}
	s.publishOwnersLocked(sid, changes)
}

// ClientConnection records a control client's connection dropping or
// coming back. A dropped owner's blocks pass on, and return when it
// reconnects unless their owner has changed since.
func (s *Server) ClientConnection(client string, lost bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.own.clients[client]
	if c == nil || c.lost == lost {
		return
	}
	c.lost = lost
	for _, sid := range s.tree.sessionIDs() {
		i := s.tree.findSession(sid)
		var changes []ownerChange
		for _, id := range s.tree.Sessions[i].blockIDs() {
			o := s.own.blocks[id]
			switch {
			case o == nil:
			case lost && o.owner == client:
				s.setOwnerLocked(id, o, o.successor(s), "lost", &changes)
				o.lost, o.kept = client, o.owner
			case !lost && o.lost == client:
				if o.owner == o.kept {
					s.setOwnerLocked(id, o, client, "restore", &changes)
				}
				o.lost, o.kept = "", ""
			}
		}
		s.publishOwnersLocked(sid, changes)
	}
}

// forgetSessionClientsLocked drops every attachment to a session that is
// going away, without releasing anything: its blocks leave with it.
func (s *Server) forgetSessionClientsLocked(sid string) {
	for _, c := range s.own.clients {
		delete(c.sessions, sid)
	}
	s.forgetRestoredLocked(sid)
}
