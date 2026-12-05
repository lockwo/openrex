package rexcontrol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// Rex pings a control client every 120 seconds, gives each ping a minute
// to be answered, and gives up after 3 unanswered pings in a row.
const (
	controlPingInterval = 120 * time.Second
	controlPingTimeout  = time.Minute
	controlPingMisses   = 3
)

// pingControl pings a control client as Rex does, until ctx ends or the
// client stops answering, which it reports. The next ping goes out an
// interval after an answer, and at once after a ping that went unanswered.
// A ping unanswered while the client sent something doesn't count: the
// client is there, and may only be slow to read.
func (h *Handler) pingControl(ctx context.Context, c *websocket.Conn, received *atomic.Uint64) bool {
	interval, timeout := keepaliveTimers()
	if h.pingInterval > 0 {
		interval, timeout = h.pingInterval, h.pingTimeout
	}
	t := time.NewTimer(interval)
	defer t.Stop()
	missed := 0
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
		}
		before := received.Load()
		p, done := context.WithTimeout(ctx, timeout)
		err := c.Ping(p)
		done()
		if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
			return false
		}
		switch {
		case err == nil:
			missed = 0
			t.Reset(interval)
			continue
		case received.Load() != before:
			missed = 0
		default:
			if missed++; missed == controlPingMisses {
				return true
			}
		}
		t.Reset(0)
	}
}

// testInterval and testTimeout are REX_TEST_KEEPALIVE_INTERVAL and
// REX_TEST_KEEPALIVE_TIMEOUT, which replace the keepalive timers of every
// control and data connection, as on Rex.
var testInterval, testTimeout time.Duration

// UseTestTimers reads Rex's test keepalive timers from the environment.
// It reports the variables it found, for the server's warning. Like Rex,
// it refuses a timer under a second.
func UseTestTimers() ([]any, error) {
	var found []any
	for _, v := range []struct {
		name string
		to   *time.Duration
	}{{"REX_TEST_KEEPALIVE_INTERVAL", &testInterval}, {"REX_TEST_KEEPALIVE_TIMEOUT", &testTimeout}} {
		s, ok := os.LookupEnv(v.name)
		if !ok {
			continue
		}
		d, err := time.ParseDuration(s)
		if err != nil {
			return nil, fmt.Errorf("%s=%q: %w", v.name, s, err)
		}
		if d < time.Second {
			return nil, fmt.Errorf("%s=%q is shorter than the minimum of 1s", v.name, s)
		}
		*v.to = d
		found = append(found, v.name, s)
	}
	return found, nil
}

// keepaliveTimers are the ping interval and the wait for each answer.
func keepaliveTimers() (time.Duration, time.Duration) {
	interval, timeout := controlPingInterval, controlPingTimeout
	if testInterval > 0 {
		interval = testInterval
	}
	if testTimeout > 0 {
		timeout = testTimeout
	}
	return interval, timeout
}
