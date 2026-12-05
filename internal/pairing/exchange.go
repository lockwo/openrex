package pairing

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"tailscale.com/types/key"
)

// A device's state, as the exchange reports it.
const (
	stateNone    = "none"
	stateWaiting = "waiting"
	stateAllowed = "allowed"
	stateRefused = "refused"
)

type reply struct {
	State string `json:"state"`
	Code  string `json:"code,omitempty"`
}

type failure struct {
	Reason string `json:"reason"`
	Error  string `json:"error"`
}

func writeReply(w http.ResponseWriter, code int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ServeExchange answers device k at Path. POST asks to pair with the
// window's token, GET waits up to pollLength for the owner's answer while
// the device waits for one, and DELETE stops waiting. Each answers with the
// device's state: none, waiting with the code, allowed or refused.
func (c *Controller) ServeExchange(w http.ResponseWriter, r *http.Request, k key.NodePublic) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeReply(w, http.StatusOK, c.wait(r, k))
	case http.MethodPost:
		body, err := io.ReadAll(io.LimitReader(r.Body, requestLimit+1))
		token, name, ok := parseRequest(body)
		if err != nil || !ok {
			writeReply(w, http.StatusBadRequest, failure{"bad_request", "the request to pair is not valid"})
			return
		}
		res, code, fail := c.ask(k, token, name)
		if fail != nil {
			writeReply(w, code, fail)
			return
		}
		writeReply(w, http.StatusOK, res)
	case http.MethodDelete:
		writeReply(w, http.StatusOK, c.withdraw(k))
	default:
		w.Header().Set("Allow", "GET, HEAD, POST, DELETE")
		writeReply(w, http.StatusMethodNotAllowed, failure{"bad_request", "use GET, POST, or DELETE"})
	}
}

// parseRequest reads a request to pair: a JSON object of at most
// requestLimit bytes with a token and an optional name.
func parseRequest(body []byte) (token, name string, ok bool) {
	if len(body) > requestLimit {
		return "", "", false
	}
	body = bytes.TrimLeft(body, " \t\r\n")
	if len(body) == 0 || body[0] != '{' {
		return "", "", false
	}
	var req struct {
		Token *string `json:"token"`
		Name  *string `json:"name"`
	}
	if json.Unmarshal(body, &req) != nil {
		return "", "", false
	}
	if req.Token != nil {
		token = *req.Token
	}
	if req.Name != nil {
		name = *req.Name
	}
	return token, CleanName(name), true
}

// stateLocked is device k's state.
func (c *Controller) stateLocked(k key.NodePublic) reply {
	if _, ok := c.deviceLocked(k); ok {
		return reply{State: stateAllowed}
	}
	w := c.windowLocked()
	switch {
	case w == nil:
		return reply{State: stateNone}
	case w.waiting != nil && w.waiting.key == k:
		return reply{State: stateWaiting, Code: w.waiting.code}
	case w.refused[k]:
		return reply{State: stateRefused}
	}
	return reply{State: stateNone}
}

// ask makes device k the device waiting for the owner's answer, if its
// token is the open window's and no other device waits.
func (c *Controller) ask(k key.NodePublic, token, name string) (reply, int, *failure) {
	c.mu.Lock()
	defer c.mu.Unlock()
	win := c.windowLocked()
	if c.closed || win == nil || subtle.ConstantTimeCompare([]byte(token), []byte(win.token)) != 1 {
		return reply{}, http.StatusForbidden, &failure{"not_pairing", "this pairing link has stopped working"}
	}
	switch {
	case win.refused[k]:
		return reply{State: stateRefused}, 0, nil
	case win.waiting != nil && win.waiting.key == k:
		c.armAbandonLocked(win.waiting)
		return reply{State: stateWaiting, Code: win.waiting.code}, 0, nil
	case win.waiting != nil:
		return reply{}, http.StatusConflict, &failure{"busy", "another device is waiting for the owner's answer"}
	}
	me := &waiter{key: k, name: name, code: newCode(), at: c.now().UTC()}
	win.waiting = me
	c.armAbandonLocked(me)
	c.signalLocked()
	c.log.Info(fmt.Sprintf("pairing: [%s] (%q) asks to pair", shortID(k), name))
	return reply{State: stateWaiting, Code: me.code}, 0, nil
}

// armAbandonLocked stops waiting for device me once it has gone
// abandonAfter without a request.
func (c *Controller) armAbandonLocked(me *waiter) {
	if me.abandon != nil {
		me.abandon.Stop()
	}
	if me.polls > 0 {
		return
	}
	me.abandon = time.AfterFunc(abandonAfter, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if w := c.window; w != nil && w.waiting == me && me.polls == 0 {
			c.dropWaitingLocked(me)
		}
	})
}

func (c *Controller) dropWaitingLocked(me *waiter) {
	c.window.waiting = nil
	if me.abandon != nil {
		me.abandon.Stop()
	}
	c.signalLocked()
	c.log.Info(fmt.Sprintf("pairing: [%s] stopped waiting", shortID(me.key)))
}

// wait answers a device's GET: at once unless it waits for the owner, and
// otherwise once the owner answers or pollLength passes.
func (c *Controller) wait(r *http.Request, k key.NodePublic) reply {
	timeout := time.NewTimer(pollLength)
	defer timeout.Stop()
	c.mu.Lock()
	defer c.mu.Unlock()
	var me *waiter
	defer func() {
		if me != nil {
			me.polls--
			if w := c.window; w != nil && w.waiting == me {
				c.armAbandonLocked(me)
			}
		}
	}()
	for {
		st := c.stateLocked(k)
		if st.State != stateWaiting {
			return st
		}
		if me == nil {
			me = c.window.waiting
			me.polls++
			if me.abandon != nil {
				me.abandon.Stop()
			}
		}
		changed := c.changed
		c.mu.Unlock()
		select {
		case <-changed:
		case <-timeout.C:
			c.mu.Lock()
			return c.stateLocked(k)
		case <-r.Context().Done():
			c.mu.Lock()
			return c.stateLocked(k)
		}
		c.mu.Lock()
	}
}

// withdraw stops waiting for device k.
func (c *Controller) withdraw(k key.NodePublic) reply {
	c.mu.Lock()
	defer c.mu.Unlock()
	if w := c.windowLocked(); w != nil && w.waiting != nil && w.waiting.key == k {
		c.dropWaitingLocked(w.waiting)
	}
	return c.stateLocked(k)
}
