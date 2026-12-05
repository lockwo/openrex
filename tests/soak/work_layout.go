//go:build unix

package main

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"time"
)

// layoutWorker is a person arranging work in an app: it creates and
// destroys sessions, opens windows, splits and floating layers, floats,
// detaches, moves, focuses and zooms blocks, moves windows between
// sessions, types and captures, and closes things, undoing some of the
// closes. It keeps at most -sessions sessions and -blocks blocks.
func layoutWorker(h *harness, rng *rand.Rand) {
	l := &layout{h: h, rng: rng, mine: map[string]bool{}}
	defer func() {
		if l.c != nil {
			l.c.close()
		}
	}()
	for sleep(h.ctx, between(rng, 300*time.Millisecond, 1500*time.Millisecond)) {
		if l.c == nil || l.c.isClosed() {
			if !l.connect("") {
				continue
			}
		}
		if chance(rng, 0.01) {
			// The connection drops, and the app comes back within the
			// minute the server keeps its client.
			tok := l.c.token
			l.c.drop()
			sleep(h.ctx, between(rng, 0, 3*time.Second))
			if !l.connect(tok) {
				continue
			}
		}
		l.step()
	}
}

type layout struct {
	h     *harness
	rng   *rand.Rand
	c     *control
	mine  map[string]bool // the sessions this worker made
	views []*view
	n     int
}

const layoutName = "soak-layout"

// connect opens the worker's connection, resuming its client with tok if
// it is set, and attaches to its sessions again unless the server resumed
// the client.
func (l *layout) connect(tok string) bool {
	c, err := l.h.connect(l.h.ctx, viaSocket, layoutName, tok)
	if !l.h.check("layout", "connect", err) {
		return false
	}
	l.c = c
	if tok != "" && !c.resumed {
		l.h.check("layout", "resume", fmt.Errorf("the server did not resume a client that dropped moments ago"))
	}
	if c.resumed {
		return true
	}
	for id := range l.mine {
		if err := c.do(l.h.ctx, "session.attach", object{"session_id": id}, nil); err != nil {
			delete(l.mine, id)
			l.h.check("layout", "attach", err)
		}
	}
	return true
}

// refresh views the worker's sessions and returns how many blocks they
// hold. A session of this worker's that it lost track of, such as one an
// undo brought back or one whose attach failed after a reconnect, is
// adopted again, so that the bound on sessions holds.
func (l *layout) refresh() int {
	var list struct {
		Sessions []struct {
			ID    string `json:"session_id"`
			Label string `json:"label"`
		} `json:"sessions"`
	}
	if err := l.c.do(l.h.ctx, "session.list", object{}, &list); err == nil {
		for _, s := range list.Sessions {
			if strings.HasPrefix(s.Label, layoutName+"-") && !l.mine[s.ID] && l.c.do(l.h.ctx, "session.attach", object{"session_id": s.ID}, nil) == nil {
				l.mine[s.ID] = true
			}
		}
	}
	l.views = l.views[:0]
	total := 0
	for id := range l.mine {
		v, err := l.c.view(l.h.ctx, id)
		if err != nil {
			if expected(err) {
				delete(l.mine, id)
			}
			l.h.check("layout", "view", err)
			continue
		}
		l.views = append(l.views, v)
		total += len(v.blocks())
	}
	return total
}

type choice struct {
	weight int
	name   string
	do     func() error
}

func (l *layout) step() {
	h, rng, ctx := l.h, l.rng, l.h.ctx
	blocks := l.refresh()
	full := blocks >= h.o.blocks
	var choices []choice
	add := func(w int, name string, do func() error) {
		if w > 0 {
			choices = append(choices, choice{w, name, do})
		}
	}
	if len(l.mine) < h.o.sessions && !full {
		w := 2
		if len(l.mine) == 0 {
			w = 20
		}
		add(w, "create_session", l.createSession)
	}
	if len(l.views) == 0 {
		if len(choices) > 0 {
			l.run(choices)
		}
		return
	}
	v := pick(rng, l.views)
	if len(l.mine) > 1 {
		add(1+boolInt(len(l.mine) >= h.o.sessions), "destroy_session", func() error { return l.destroy(v) })
	}
	if !full {
		add(3, "new_window", func() error {
			return l.c.do(ctx, "session.new_window", object{"session_id": v.SessionID, "layout": l.node(), "focus": chance(rng, 0.7)}, nil)
		})
		add(2, "new_layer", func() error {
			if len(v.Windows) == 0 {
				return nil
			}
			return l.c.do(ctx, "session.new_layer", object{"session_id": v.SessionID, "window_id": pick(rng, v.Windows).ID, "bounds": l.bounds(), "layout": l.node(), "focus": chance(rng, 0.5)}, nil)
		})
	}
	ids := v.blocks()
	if len(ids) == 0 {
		l.run(choices)
		return
	}
	b := pick(rng, ids)
	if !full {
		add(4, "new_split", func() error {
			return l.c.do(ctx, "session.new_split", object{"session_id": v.SessionID, "anchor_id": b, "direction": pick(rng, []string{"horizontal", "vertical"}),
				"side": pick(rng, []string{"before", "after"}), "layout": l.node(), "focus": chance(rng, 0.5)}, nil)
		})
	}
	closeWeight := 2 + 4*boolInt(full)
	add(closeWeight, "close_block", func() error {
		undoable := chance(rng, 0.5)
		if err := l.c.do(ctx, "block.close", object{"session_id": v.SessionID, "block_id": b, "undoable": undoable}, nil); err != nil || !undoable {
			return err
		}
		return l.maybeUndo()
	})
	if len(v.Windows) > 1 {
		add(closeWeight, "close_window", func() error {
			undoable := chance(rng, 0.5)
			if err := l.c.do(ctx, "session.close_window", object{"session_id": v.SessionID, "window_id": pick(rng, v.Windows).ID, "undoable": undoable}, nil); err != nil || !undoable {
				return err
			}
			return l.maybeUndo()
		})
	}
	for _, w := range v.Windows {
		for _, ly := range w.Layers {
			if ly.Kind == "floating" {
				id := ly.ID
				add(1, "close_layer", func() error {
					return l.c.do(ctx, "session.close_layer", object{"session_id": v.SessionID, "layer_id": id}, nil)
				})
			} else if len(ly.Blocks) > 1 {
				fb := pick(rng, ly.Blocks).ID
				add(1, "float_block", func() error {
					return l.c.do(ctx, "session.float_block", object{"session_id": v.SessionID, "block_id": fb, "bounds": l.bounds()}, nil)
				})
			}
		}
	}
	if len(ids) > 1 {
		other := pick(rng, ids)
		add(1, "detach_move", func() error {
			if other == b {
				return nil
			}
			if err := l.c.do(ctx, "session.detach_block", object{"session_id": v.SessionID, "block_id": b}, nil); err != nil {
				return err
			}
			sleep(ctx, between(rng, 0, time.Second))
			err := l.c.do(ctx, "session.move_block", object{"session_id": v.SessionID, "block_id": b, "anchor_block_id": other, "direction": pick(rng, []string{"horizontal", "vertical"})}, nil)
			if err != nil {
				// The anchor went away: close the block rather than leave
				// it detached.
				_ = l.c.do(ctx, "block.close", object{"session_id": v.SessionID, "block_id": b}, nil)
			}
			return err
		})
	}
	add(2, "focus_zoom", func() error {
		if err := l.c.do(ctx, "session.focus_block", object{"session_id": v.SessionID, "block_id": b}, nil); err != nil {
			return err
		}
		return l.c.do(ctx, "session.zoom_block", object{"session_id": v.SessionID, "block_id": b, "zoom": chance(rng, 0.5)}, nil)
	})
	if len(l.views) > 1 && len(v.Windows) > 1 {
		to := pick(rng, l.views)
		add(1, "transfer_window", func() error {
			if to.SessionID == v.SessionID {
				return nil
			}
			return l.c.do(ctx, "session.transfer_window", object{"session_id": v.SessionID, "window_id": pick(rng, v.Windows).ID, "to_session_id": to.SessionID}, nil)
		})
	}
	add(3, "write", func() error {
		return l.c.terminal(ctx, "write", v.SessionID, b, object{"data": fmt.Sprintf("echo soak %d\n", rng.IntN(1e6))}, nil)
	})
	add(2, "capture", func() error {
		return l.c.terminal(ctx, "format", v.SessionID, b, object{"format": pick(rng, []string{"text", "html", "vt"}), "max_bytes": 65536}, nil)
	})
	l.run(choices)
}

func (l *layout) run(choices []choice) {
	total := 0
	for _, c := range choices {
		total += c.weight
	}
	if total == 0 {
		return
	}
	n := l.rng.IntN(total)
	for _, c := range choices {
		if n < c.weight {
			l.h.check("layout", c.name, c.do())
			return
		}
		n -= c.weight
	}
}

func (l *layout) createSession() error {
	l.n++
	var cr created
	err := l.c.do(l.h.ctx, "session.create", object{"label": fmt.Sprintf("soak-layout-%d", l.n), "initial_windows": []any{object{"layout": l.node()}}}, &cr)
	if err != nil {
		return err
	}
	l.mine[cr.SessionID] = true
	return l.c.do(l.h.ctx, "session.attach", object{"session_id": cr.SessionID}, nil)
}

// destroy destroys v's session, as undoable half the time, and undoes half
// of those. An undone session comes back with no client attached.
func (l *layout) destroy(v *view) error {
	undoable := chance(l.rng, 0.5)
	if err := l.c.do(l.h.ctx, "session.destroy", object{"session_id": v.SessionID, "undoable": undoable}, nil); err != nil {
		return err
	}
	delete(l.mine, v.SessionID)
	if !undoable || !chance(l.rng, 0.5) {
		return nil
	}
	sleep(l.h.ctx, between(l.rng, 0, 3*time.Second))
	if err := l.c.do(l.h.ctx, "client.undo_close", object{}, nil); err != nil {
		return err
	}
	l.h.stats.op("layout.undo_destroy")
	if err := l.c.do(l.h.ctx, "session.attach", object{"session_id": v.SessionID}, nil); err != nil {
		return err
	}
	l.mine[v.SessionID] = true
	return nil
}

// maybeUndo undoes the close just made half the time, after a moment, and
// otherwise leaves it for the server to free after its minute.
func (l *layout) maybeUndo() error {
	if !chance(l.rng, 0.5) {
		return nil
	}
	sleep(l.h.ctx, between(l.rng, 0, 3*time.Second))
	err := l.c.do(l.h.ctx, "client.undo_close", object{}, nil)
	if err == nil {
		l.h.stats.op("layout.undo_close")
	}
	return err
}

// node is a new block or pair of blocks running a mix of programs: the
// account's shell, an idle program, a ticker and a styled printer.
func (l *layout) node() object {
	one := func() object {
		switch r := l.rng.IntN(20); {
		case r < 5:
			return shellNode()
		case r < 11:
			return programNode(progIdle, false)
		case r < 17:
			return programNode(progTicker, false)
		default:
			return programNode(progStyled, false)
		}
	}
	if chance(l.rng, 0.2) {
		return splitNode(pick(l.rng, []string{"horizontal", "vertical"}), one(), one())
	}
	return one()
}

func (l *layout) bounds() []float64 {
	x, y := l.rng.Float64()*0.4, l.rng.Float64()*0.4
	return []float64{x, y, 0.2 + l.rng.Float64()*(0.55-x), 0.2 + l.rng.Float64()*(0.55-y)}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
