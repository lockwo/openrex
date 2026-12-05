package pairing

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"go4.org/mem"
	"tailscale.com/types/key"
)

// Browser pairing is OpenRex's own addition, off unless Options.Browser is
// set: a browser can't dial the tunnel, so it pastes the pairing link on
// the server's own web page and asks over the HTTP listener at
// BrowserPath, with a key of its own as its bearer credential. The owner
// confirms it like any device. From then on the browser presents its key,
// and the server knows it by the key's digest, as a node key.
const (
	// BrowserPath is where a browser asks to pair.
	BrowserPath = "/api/pair"

	browserKeyBytes = 32
	heartbeat       = 20 * time.Second
)

// NewBrowserKey makes a browser's key.
func NewBrowserKey() string {
	var b [browserKeyBytes]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// BrowserDevice is the device a browser key names.
func BrowserDevice(bearer string) (key.NodePublic, bool) {
	b, err := base64.RawURLEncoding.DecodeString(bearer)
	if err != nil || len(b) != browserKeyBytes {
		return key.NodePublic{}, false
	}
	sum := sha256.Sum256(append([]byte("openrex pairing device key\x00"), b...))
	return key.NodePublicFromRaw32(mem.B(sum[:])), true
}

// BrowserPairing reports whether browsers may pair.
func (c *Controller) BrowserPairing() bool { return c.browser }

func bearer(r *http.Request) string {
	v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return v
}

func browserReply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type use struct{ cancel context.CancelFunc }

// ServeBrowserExchange answers a browser that asks to pair, with its key as
// its bearer credential and {"token", "name"}. The reply streams one JSON
// object per line: first {"state":"waiting","code",...}, then the owner's
// answer: "paired", "refused" or "closed".
func (c *Controller) ServeBrowserExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		browserReply(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	k, ok := BrowserDevice(bearer(r))
	body, err := io.ReadAll(io.LimitReader(r.Body, requestLimit+1))
	token, name, valid := parseRequest(body)
	if !ok || err != nil || !valid {
		browserReply(w, http.StatusBadRequest, map[string]string{"error": "the request to pair is not valid"})
		return
	}
	id := k.String()
	c.mu.Lock()
	if _, paired := c.deviceLocked(k); paired {
		c.mu.Unlock()
		browserReply(w, http.StatusOK, map[string]string{"state": "paired", "device_id": id})
		return
	}
	c.mu.Unlock()
	res, code, fail := c.ask(k, token, name)
	switch {
	case fail != nil:
		browserReply(w, code, map[string]string{"error": fail.Error})
		return
	case res.State == stateRefused:
		browserReply(w, http.StatusForbidden, map[string]string{"error": "the owner turned this device away"})
		return
	}
	c.mu.Lock()
	first := map[string]string{"state": "waiting", "device_id": id, "code": res.Code}
	var me *waiter
	if win := c.windowLocked(); win != nil && win.waiting != nil && win.waiting.key == k {
		me = win.waiting
		first["server"], first["open_until"] = win.name, stamp(win.until)
		me.polls++
		if me.abandon != nil {
			me.abandon.Stop()
		}
	}
	server := first["server"]
	c.mu.Unlock()
	if me == nil {
		browserReply(w, http.StatusOK, map[string]string{"state": "closed", "device_id": id, "error": "the pairing window closed before the owner answered"})
		return
	}
	defer func() {
		c.mu.Lock()
		me.polls--
		if w := c.window; w != nil && w.waiting == me {
			c.dropWaitingLocked(me)
		}
		c.mu.Unlock()
	}()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	flush := func() bool { return http.NewResponseController(w).Flush() == nil }
	if enc.Encode(first) != nil || !flush() {
		return
	}
	tick := time.NewTicker(heartbeat)
	defer tick.Stop()
	for {
		c.mu.Lock()
		st, changed := c.stateLocked(k), c.changed
		c.mu.Unlock()
		var line map[string]string
		switch st.State {
		case stateAllowed:
			line = map[string]string{"state": "paired", "device_id": id, "server": server}
		case stateRefused:
			line = map[string]string{"state": "refused", "device_id": id, "error": "the owner turned this device away"}
		case stateNone:
			line = map[string]string{"state": "closed", "device_id": id, "error": "the pairing window closed before the owner answered"}
		}
		if line != nil {
			_ = enc.Encode(line)
			flush()
			return
		}
		select {
		case <-changed:
		case <-r.Context().Done():
			return
		case <-tick.C:
			if _, err := w.Write([]byte("\n")); err != nil || !flush() {
				return
			}
		}
	}
}

// ServeDevice serves h for a request that presents a paired browser's key
// and reports whether it did. The request's context ends as soon as the
// device is removed.
func (c *Controller) ServeDevice(w http.ResponseWriter, r *http.Request, h http.Handler) bool {
	k, ok := BrowserDevice(bearer(r))
	if !ok {
		return false
	}
	c.mu.Lock()
	d, paired := c.deviceLocked(k)
	if !paired {
		c.mu.Unlock()
		return false
	}
	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), deviceKey{}, d))
	u := &use{cancel: cancel}
	if c.uses[k] == nil {
		c.uses[k] = map[*use]struct{}{}
	}
	c.uses[k][u] = struct{}{}
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		delete(c.uses[k], u)
		if len(c.uses[k]) == 0 {
			delete(c.uses, k)
		}
		c.mu.Unlock()
	}()
	h.ServeHTTP(w, r.WithContext(ctx))
	return true
}

// cancelUsesLocked ends every request device k has open.
func (c *Controller) cancelUsesLocked(k key.NodePublic) {
	for u := range c.uses[k] {
		u.cancel()
	}
}
