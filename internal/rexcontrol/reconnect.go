package rexcontrol

import (
	"context"
	"sync"
	"time"
)

// Tokens are scoped to this Handler's owner-only peer identity. Only an
// unexpectedly disconnected client can be resumed. A clean close (including
// an explicit detach) never grants a second lease on streams or tickets.
type reconnects struct {
	sync.Mutex
	waiting map[string]*parkedClient
}
type parkedClient struct {
	id, scope string
	attached  map[string]uint64
	until     time.Time
	timer     *time.Timer
	stop      func() bool
}

// rev is the revision the connection negotiated.
func (h *Handler) openClient(hello frame, principal any, rev int) (string, map[string]uint64, string, bool) {
	p := &h.lost
	p.Lock()
	v := p.waiting[hello.Reconnect]
	if v != nil && time.Now().Before(v.until) {
		delete(p.waiting, hello.Reconnect)
		v.timer.Stop()
		v.stop()
		p.Unlock()
		h.api.ClientConnection(v.id, false)
		h.peers.connection(v.id, false, hello.Client, rev)
		return v.id, v.attached, v.scope, true
	}
	p.Unlock()
	id := "client:" + newUUID()
	h.peers.join(id, hello.Client, principal, rev)
	return id, map[string]uint64{}, "", false
}
func (h *Handler) retainClient(key, id string, attached map[string]uint64, scope string) bool {
	p := &h.lost
	p.Lock()
	defer p.Unlock()
	if len(p.waiting) >= 256 {
		return false
	}
	if p.waiting == nil {
		p.waiting = make(map[string]*parkedClient)
	}
	v := &parkedClient{id: id, scope: scope, attached: attached, until: time.Now().Add(streamTTL)}
	p.waiting[key] = v
	expire := func() {
		p.Lock()
		if p.waiting[key] != v {
			p.Unlock()
			return
		}
		delete(p.waiting, key)
		v.stop()
		v.timer.Stop()
		p.Unlock()
		h.leave(id)
	}
	v.timer = time.AfterFunc(streamTTL, expire)
	v.stop = context.AfterFunc(h.ctx, expire)
	h.api.ClientConnection(id, true)
	h.peers.connection(id, true, clientInfo{}, 0)
	return true
}

// leave ends a client. Like Rex, it detaches the client from each session
// in the order it attached, which frees its held closes there, passes its
// blocks on and announces client_disconnected, and then lets go of the
// rest.
func (h *Handler) leave(id string) {
	for _, sid := range h.peers.sessionsByAttach(id) {
		h.api.ClientDetached(id, sid)
		h.peers.attachment(id, sid, false)
	}
	h.api.ClientLeft(id)
	h.peers.leave(id)
	h.revokeData(id, "", false)
}

// rev is the revision a reconnected client's new connection uses.
func (p *peers) connection(id string, lost bool, info clientInfo, rev int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.live[id]
	state := "connected"
	if lost {
		v.lostAt = time.Now().UTC()
		state = "lost"
	} else {
		v.lostAt = time.Time{}
		v.revision = rev
		if info != (clientInfo{}) {
			v.info = info
		}
	}
	for s := range v.sessions {
		data := obj{"client_id": id, "principal": v.principal, "connection_state": state}
		if lost {
			data["connection_lost_at"] = v.lostAt
		}
		p.events.Emit("client.connection_changed", s, "", data)
	}
	p.events.Emit("client.changed", "", "", obj{"client": peerView(id, v, true)})
}
