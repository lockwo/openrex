//go:build unix

package main

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"
)

// printing records when each burst's program printed, so that a refused
// resume can be judged against what its block printed meanwhile.
type printing struct {
	mu    sync.Mutex
	until map[string]time.Time // zero while the program still prints
}

func (p *printing) set(block string, until time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.until == nil {
		p.until = make(map[string]time.Time)
	}
	p.until[block] = until
}

// since reports whether a burst printed in block at any time after t.
func (p *printing) since(block string, t time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, ok := p.until[block]
	return ok && (u.IsZero() || u.After(t))
}

// outputWorker keeps one terminal printing steadily for the whole run and
// opens bursts beside it: lines of numbers, hex dumps, raw binary noise,
// styled text with titles, links and directory reports, and now and then a
// dump large enough to fill the scrollback to its cap. Each burst stays
// open, holding its scrollback, until three newer ones push it out.
func outputWorker(h *harness, rng *rand.Rand) {
	ctx := h.ctx
	c, err := h.connect(ctx, viaSocket, "soak-output", "")
	if !h.check("output", "connect", err) {
		return
	}
	defer c.close()
	var s created
	if !h.check("output", "create", c.do(ctx, "session.create", object{"label": "soak-out", "initial_windows": []any{object{"layout": programNode(progSteady, false)}}}, &s)) {
		return
	}
	if !h.check("output", "attach", c.do(ctx, "session.attach", object{"session_id": s.SessionID}, nil)) {
		return
	}
	steady := s.firstBlock()
	var live []string // burst windows, oldest first
	lastGrow, lastClear := time.Now(), time.Now()
	for n := 1; sleep(ctx, between(rng, 10*time.Second, 30*time.Second)); n++ {
		if c.isClosed() {
			return
		}
		if time.Since(lastClear) > 10*time.Minute {
			// People clear long-running terminals; the steady one's
			// scrollback stays bounded that way.
			h.check("output", "clear", c.terminal(ctx, "clear", s.SessionID, steady, nil, nil))
			lastClear = time.Now()
		}
		for len(live) >= 3 {
			h.check("output", "close_burst", c.do(ctx, "session.close_window", object{"session_id": s.SessionID, "window_id": live[0]}, nil))
			live = live[1:]
		}
		kind, script := burst(rng, n)
		if time.Since(lastGrow) > 6*time.Minute && pressure() < 4 {
			// About 75 MB of hex: more than the 64 MiB scrollback holds.
			kind, script = "grow", fmt.Sprintf(`head -c 25000000 /dev/urandom | od -An -tx1 -v; echo "SOAK-DONE %d"`, n)
			lastGrow = time.Now()
		}
		var w struct {
			WindowID string   `json:"window_id"`
			BlockIDs []string `json:"block_ids"`
		}
		if !h.check("output", "open_"+kind, c.do(ctx, "session.new_window", object{"session_id": s.SessionID, "layout": programNode(script, true), "focus": false}, &w)) {
			continue
		}
		live = append(live, w.WindowID)
		h.printing.set(w.BlockIDs[0], time.Time{})
		if !waitExit(ctx, c, s.SessionID, w.BlockIDs[0], 3*time.Minute) {
			if ctx.Err() == nil {
				h.check("output", kind, fmt.Errorf("the %s burst's program had not exited after 3 minutes", kind))
			}
			continue
		}
		h.printing.set(w.BlockIDs[0], time.Now())
		h.stats.op("output." + kind)
		h.check("output", "capture", c.terminal(ctx, "format", s.SessionID, w.BlockIDs[0], object{"format": "text", "max_bytes": 1 << 20}, nil))
		if chance(rng, 0.2) {
			h.check("output", "reset", c.terminal(ctx, pick(rng, []string{"clear", "reset"}), s.SessionID, w.BlockIDs[0], nil, nil))
		}
	}
}

// burst is the n-th burst's program.
func burst(rng *rand.Rand, n int) (string, string) {
	done := fmt.Sprintf(`; echo "SOAK-DONE %d"`, n)
	switch rng.IntN(4) {
	case 0:
		return "lines", fmt.Sprintf(`seq 1 %d`, sizeBetween(rng, 10000, 400000)) + done
	case 1:
		return "hex", fmt.Sprintf(`head -c %d /dev/urandom | od -An -tx1 -v`, sizeBetween(rng, 64<<10, 4<<20)) + done
	case 2:
		// Binary noise can switch screens and modes and ask the terminal
		// questions; a reset afterwards puts it back.
		return "binary", fmt.Sprintf(`head -c %d /dev/urandom; printf '\033c'`, sizeBetween(rng, 16<<10, 512<<10)) + done
	default:
		return "styled", fmt.Sprintf(`i=0; while [ $i -lt %d ]; do i=$((i+1)); printf '\033]0;burst %%d\007\033]7;file://localhost/tmp/%%d\007\033[38;5;%%dm%%d\033[0m \033]8;;https://example.com/%%d\033\\link\033]8;;\033\\\n' $i $i $((i%%256)) $i $i; done`, sizeBetween(rng, 500, 8000)) + done
	}
}

// waitExit polls until the terminal's program has exited.
func waitExit(ctx context.Context, c *control, session, block string, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) && sleep(ctx, 500*time.Millisecond) {
		var p struct {
			LastExit any `json:"last_exit"`
		}
		if err := c.terminal(ctx, "process", session, block, nil, &p); err != nil {
			return false
		}
		if p.LastExit != nil {
			return true
		}
	}
	return false
}
