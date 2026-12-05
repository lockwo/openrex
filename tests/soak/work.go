//go:build unix

package main

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"time"
)

// worker is one strand of the work. Each runs until h.ctx ends, with its
// own generator, and leaves nothing running when it returns.
type worker struct {
	name string
	run  func(h *harness, rng *rand.Rand)
}

var workers = []worker{
	{"layout", layoutWorker},
	{"output", outputWorker},
	{"app", func(h *harness, rng *rand.Rand) { viewerWorker(h, rng, "app", viaSocket) }},
	{"web", func(h *harness, rng *rand.Rand) { viewerWorker(h, rng, "web", viaHTTP) }},
	{"browser", browserWorker},
	{"subscriber", subscriberWorker},
	{"events", eventsWorker},
	{"cli", cliWorker},
	{"forward", forwardWorker},
	{"transfer", transferWorker},
}

// sleep waits for d, and reports false if the work stopped first.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func between(rng *rand.Rand, lo, hi time.Duration) time.Duration {
	return lo + time.Duration(rng.Int64N(int64(hi-lo)+1))
}

func chance(rng *rand.Rand, p float64) bool { return rng.Float64() < p }

func pick[T any](rng *rand.Rand, v []T) T { return v[rng.IntN(len(v))] }

// sizeBetween is a size spread evenly in log scale between lo and hi, so
// small and large sizes both come up often.
func sizeBetween(rng *rand.Rand, lo, hi int) int {
	f := float64(lo)
	for f*2 <= float64(hi) && chance(rng, 0.5) {
		f *= 2
	}
	return int(f + rng.Float64()*f)
}

// Terminal programs. Each runs through /bin/sh, started directly rather
// than through the account's login shell.
const (
	progIdle   = `exec sleep 1000000`
	progTicker = `i=0; while :; do i=$((i+1)); echo "tick $i"; sleep 1; done`
	progStyled = `i=0; while :; do i=$((i+1)); printf '\033]0;soak %d\007\033]7;file://localhost/tmp/%d\007\033[1;3%dmcolor %d\033[0m \033]8;;https://example.com/%d\033\\link %d\033]8;;\033\\\n' $i $i $((i%8)) $i $i $i; sleep 2; done`
	progSteady = `i=0; while :; do i=$((i+1)); echo "steady $i"; sleep 0.2; done`
)

const terminalFlavor = "com.superlogical.terminal.shell"

// shellNode is a layout node for a terminal running the account's shell,
// interactive, as a person opens one.
func shellNode() object { return object{"block": object{"flavor": terminalFlavor}} }

// programNode is a layout node for a terminal running script. A terminal
// kept open stays after its program exits.
func programNode(script string, keepOpen bool) object {
	opts := object{"command": []string{"/bin/sh", "-c", script}, "shell": "none", "login": false}
	if keepOpen {
		opts["exit"] = object{"on_completion": false}
	}
	return object{"block": object{"flavor": terminalFlavor, "options": opts}}
}

func splitNode(direction string, before, after object) object {
	return object{"split": object{"direction": direction, "before": before, "after": after}}
}

// view is the part of session.view the workers use.
type view struct {
	SessionID string `json:"session_id"`
	Label     string `json:"label"`
	Windows   []struct {
		ID     string `json:"window_id"`
		Layers []struct {
			ID     string `json:"layer_id"`
			Kind   string `json:"kind"`
			Blocks []struct {
				ID string `json:"block_id"`
			} `json:"blocks"`
		} `json:"layers"`
	} `json:"windows"`
}

func (v *view) blocks() []string {
	var out []string
	for _, w := range v.Windows {
		for _, l := range w.Layers {
			for _, b := range l.Blocks {
				out = append(out, b.ID)
			}
		}
	}
	return out
}

func (c *control) view(ctx context.Context, session string) (*view, error) {
	var v view
	if err := c.do(ctx, "session.view", object{"session_id": session}, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// blockCall calls one of a block's methods.
func (c *control) blockCall(ctx context.Context, creator, method, session, block string, args object, out any) error {
	if args == nil {
		args = object{}
	}
	return c.do(ctx, creator+"."+method, object{"session_id": session, "block_id": block, "method": method, "args": args}, out)
}

func (c *control) terminal(ctx context.Context, method, session, block string, args object, out any) error {
	return c.blockCall(ctx, "com.superlogical.terminal", method, session, block, args, out)
}

// sessions lists the server's sessions.
func (c *control) sessions(ctx context.Context) ([]sessionEntry, error) {
	var list struct {
		Sessions []sessionEntry `json:"sessions"`
	}
	err := c.do(ctx, "session.list", object{}, &list)
	return list.Sessions, err
}

type sessionEntry struct {
	ID    string `json:"session_id"`
	Label string `json:"label"`
}

// isClosed reports whether the connection has ended.
func (c *control) isClosed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func decode[T any](s string) (T, error) {
	var v T
	err := json.Unmarshal([]byte(s), &v)
	return v, err
}
