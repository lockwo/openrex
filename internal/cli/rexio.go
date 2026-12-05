package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"github.com/lockwo/openrex/internal/terminalfmt"
)

// The terminal commands: send, capture and wait, which act on one block
// through the connection the invocation attached.

// terminalTarget resolves the block a send or capture names and attaches
// to its session, as Rex's CLI does, then describes it.
func (c *client) terminalTarget(ctx context.Context, in *invocation) (target, json.RawMessage, error) {
	query := in.str("block")
	if in.set["target"] {
		if in.set["block"] {
			return target{}, nil, usage(in.cmd, "--target and --block cannot be used together")
		}
		query = in.str("target")
	}
	t, err := c.resolveOne(ctx, "block", query, in.str("session"), in.str("window"))
	if err != nil {
		return target{}, nil, err
	}
	if err := c.attach(ctx, t.Session); err != nil {
		return target{}, nil, err
	}
	var d json.RawMessage
	if err := c.rpc(ctx, "session.describe_block", map[string]string{"session_id": t.Session, "block_id": t.Block}, &d); err != nil {
		return target{}, nil, err
	}
	return t, d, nil
}

func (c *client) blockMethod(ctx context.Context, t target, method string, args, result any) error {
	return c.rpc(ctx, "block.method", map[string]any{"session_id": t.Session, "block_id": t.Block, "method": method, "args": args}, result)
}

func runSend(ctx context.Context, c *client, in *invocation) (int, error) {
	t, _, err := c.terminalTarget(ctx, in)
	if err != nil {
		return 0, err
	}
	write := func(text string) error {
		return c.blockMethod(ctx, t, "write", map[string]string{"data": text}, nil)
	}
	text := strings.Join(in.args, " ")
	if len(in.args) == 0 {
		// Rex sends what it reads from stdin, in one write.
		b, err := io.ReadAll(in.stdin)
		if err != nil {
			return 0, err
		}
		text = string(b)
	}
	if in.on("enter") {
		text += "\r"
	}
	return 0, write(text)
}

// captureBudget is the most a format page carries, as Rex asks for it.
const captureBudget = 983040

func runCapture(ctx context.Context, c *client, in *invocation) (int, error) {
	if f := in.str("format"); f != "text" && f != "html" && f != "vt" {
		return 0, usage(in.cmd, "invalid format %q: want text, html, or vt", f)
	}
	replay := in.on("raw") || in.set["cols"] || in.set["rows"]
	if in.on("raw") && (in.on("trim") || in.set["cols"] || in.set["rows"] || in.set["format"] || in.on("unwrap")) {
		return 0, usage(in.cmd, "--raw cannot be combined with screen formatting")
	}
	if (in.set["cols"] || in.set["rows"]) && (in.on("unwrap") || in.str("format") != "text") {
		return 0, usage(in.cmd, "explicit capture dimensions support only text replay without --unwrap")
	}
	for _, dim := range []string{"cols", "rows"} {
		if in.set[dim] && (in.num(dim) <= 0 || in.num(dim) > 2000) {
			return 0, usage(in.cmd, "--%s must be 1..2000", dim)
		}
	}
	t, _, err := c.terminalTarget(ctx, in)
	if err != nil {
		return 0, err
	}
	if replay {
		return 0, c.replay(ctx, t, in)
	}
	args := map[string]any{"format": in.str("format")}
	if in.on("trim") {
		args["trim"] = true
	}
	if in.on("unwrap") {
		args["unwrap"] = true
	}
	args["max_bytes"] = captureBudget
	var first struct {
		Content *string `json:"content"`
		ID      int64   `json:"id"`
		Total   int     `json:"total"`
	}
	if err := c.blockMethod(ctx, t, "format", args, &first); err != nil {
		return 0, err
	}
	if first.Content == nil {
		return 0, fail(4, "server omitted formatted content")
	}
	part := *first.Content
	for offset := 0; ; {
		if _, err := io.WriteString(in.out, part); err != nil {
			return 0, err
		}
		offset += len(part)
		if first.ID == 0 || offset == first.Total {
			break
		}
		if len(part) == 0 || offset > first.Total {
			return 0, fail(4, "invalid format page offset")
		}
		var page struct {
			ID    int64  `json:"id"`
			Data  string `json:"data"`
			Total int    `json:"total"`
			EOF   bool   `json:"eof"`
		}
		if err := c.blockMethod(ctx, t, "blob_read", map[string]any{"id": first.ID, "offset": offset, "max_bytes": captureBudget}, &page); err != nil {
			return 0, err
		}
		if page.ID != first.ID || page.Total != first.Total || len(page.Data) == 0 || len(page.Data) > first.Total-offset || page.EOF != (len(page.Data) == first.Total-offset) {
			return 0, fail(4, "invalid format result page")
		}
		part = page.Data
	}
	if !strings.HasSuffix(part, "\n") {
		_, err = io.WriteString(in.out, "\n")
	}
	return 0, err
}

// retained is one read of a terminal's retained output, OpenRex's
// openrex.output terminal method.
type retained struct {
	Start int64  `json:"start"`
	Next  int64  `json:"next"`
	Data  []byte `json:"data"`
}

// replay writes a terminal's retained output bytes (--raw), or replays them
// at an explicit size as text: OpenRex's own capture options.
func (c *client) replay(ctx context.Context, t target, in *invocation) error {
	read := func(offset int64) (retained, error) {
		var r retained
		err := c.blockMethod(ctx, t, "openrex.output", map[string]any{"offset": offset}, &r)
		if err == nil && (r.Start < 0 || r.Next < r.Start || r.Next-r.Start != int64(len(r.Data))) {
			err = errors.New("invalid offsets in server output")
		}
		return r, err
	}
	// Pin the end before replay so a running producer cannot extend it.
	tail, err := read(math.MaxInt64)
	if err != nil {
		return err
	}
	end := tail.Next
	var buf bytes.Buffer
	var sink io.Writer = &buf
	if in.on("raw") {
		sink = in.out
	}
	truncated := false
	for offset := int64(0); offset < end; {
		chunk, err := read(offset)
		if err != nil {
			return err
		}
		if chunk.Start < offset {
			return fail(4, "server returned overlapping output")
		}
		if chunk.Start > offset {
			truncated = true
		}
		if chunk.Start >= end {
			break
		}
		if chunk.Next <= offset {
			return fail(4, "terminal history changed during capture")
		}
		if _, err = sink.Write(chunk.Data[:min(int64(len(chunk.Data)), end-chunk.Start)]); err != nil {
			return err
		}
		offset = chunk.Next
	}
	if truncated {
		fmt.Fprintln(in.stderr, "openrex: terminal history was truncated; capture uses retained bytes only")
	}
	if in.on("raw") {
		return nil
	}
	var size struct {
		Cols int `json:"columns"`
		Rows int `json:"rows"`
	}
	if !in.set["cols"] || !in.set["rows"] {
		if err := c.blockMethod(ctx, t, "size", map[string]any{}, &size); err != nil {
			return err
		}
	}
	cols, rows := size.Cols, size.Rows
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	if in.set["cols"] {
		cols = in.num("cols")
	}
	if in.set["rows"] {
		rows = in.num("rows")
	}
	screen, err := terminalfmt.Render(buf.Bytes(), terminalfmt.Options{Columns: cols, Rows: rows, Padded: !in.on("trim")})
	if err != nil {
		return fail(1, "%s; use --raw or specify dimensions", err)
	}
	if screen != "" || !in.on("trim") {
		screen += "\n"
	}
	_, err = io.WriteString(in.out, screen)
	return err
}

// childExit is how a block's program ended, the payload stock wait --json
// writes.
type childExit struct {
	Code  int    `json:"exit_code"`
	Error string `json:"error,omitempty"`
}

// failure is the stock CLI's report of a child exit: its status (reduced
// modulo 256, or 1 after a signal) with the reason as the error.
func (e childExit) failure() error {
	if e.Code == 0 && e.Error == "" {
		return nil
	}
	status, msg := e.Code&0xff, e.Error
	if e.Code < 0 {
		status = 1
	}
	if msg == "" {
		msg = fmt.Sprintf("exit status %d", e.Code)
	}
	return fail(status, "%s", msg)
}

// sessionEvent is one event of an attached session, as the connection
// delivers it.
type sessionEvent struct {
	Type    string `json:"type"`
	Payload struct {
		SessionID string `json:"session_id"`
		Event     struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		} `json:"event"`
	} `json:"payload"`
}

// ended watches the connection's events until the target ends: a block's
// child exits or the block closes, a window closes, or the session is
// destroyed. It returns the payload that ended the wait.
func (c *client) ended(ctx context.Context, t target, terminal bool) (json.RawMessage, *childExit, error) {
	conn, err := c.control(ctx)
	if err != nil {
		return nil, nil, err
	}
	for {
		var raw json.RawMessage
		var ok bool
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case raw, ok = <-conn.Events:
		}
		if !ok {
			return nil, nil, fail(1, "%s", conn.Lost())
		}
		var e sessionEvent
		if json.Unmarshal(raw, &e) != nil {
			continue
		}
		if e.Type == "session_destroyed" && e.Payload.SessionID == t.Session {
			var top struct {
				Payload json.RawMessage `json:"payload"`
			}
			_ = json.Unmarshal(raw, &top)
			if terminal {
				return top.Payload, &childExit{Code: 1}, nil
			}
			return top.Payload, nil, nil
		}
		if e.Type != "session_event" || e.Payload.SessionID != t.Session {
			continue
		}
		ev := e.Payload.Event
		var p struct {
			Block   string          `json:"block_id"`
			Window  string          `json:"window_id"`
			Name    string          `json:"name"`
			Payload json.RawMessage `json:"payload"`
		}
		_ = json.Unmarshal(ev.Payload, &p)
		switch {
		case t.Kind == "block" && ev.Type == "block_event" && p.Block == t.Block && p.Name == "child_exited":
			var exit childExit
			if err := json.Unmarshal(p.Payload, &exit); err != nil {
				return nil, nil, fail(4, "invalid server event: %v", err)
			}
			return p.Payload, &exit, nil
		case t.Kind == "block" && ev.Type == "block_closed" && p.Block == t.Block:
			if terminal {
				return ev.Payload, &childExit{Code: 1}, nil
			}
			return ev.Payload, nil, nil
		case t.Kind == "window" && ev.Type == "window_closed" && p.Window == t.Window:
			return ev.Payload, nil, nil
		}
	}
}

// waitChild waits for a terminal's child to exit, through the events of
// the attached connection.
func (c *client) waitChild(ctx context.Context, t target) (childExit, error) {
	_, exit, err := c.ended(ctx, t, true)
	if err != nil {
		return childExit{}, err
	}
	if exit == nil {
		return childExit{Code: 1}, nil
	}
	return *exit, nil
}

func runWait(ctx context.Context, c *client, in *invocation) (int, error) {
	query := in.args[0]
	var limit time.Duration
	if in.set["for"] {
		limit, _ = time.ParseDuration(in.str("for"))
	}
	kinds := []string{"block", "window", "session"}
	if in.set["session"] {
		kinds = kinds[:2]
	}
	targets, err := c.resolve(ctx, kinds, []string{query}, in.str("session"), in.str("window"))
	if err != nil {
		return 0, err
	}
	t := targets[0]
	if err := c.attach(ctx, t.Session); err != nil {
		return 0, err
	}
	waitCtx := ctx
	if limit > 0 {
		var cancel context.CancelFunc
		waitCtx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	var payload json.RawMessage
	var exit *childExit
	terminal := false
	switch t.Kind {
	case "block":
		var d struct {
			Block struct {
				Creator string `json:"creator_name"`
			} `json:"block"`
		}
		if err := c.rpc(ctx, "session.describe_block", map[string]string{"session_id": t.Session, "block_id": t.Block}, &d); err != nil {
			return 0, err
		}
		if terminal = d.Block.Creator == "com.superlogical.terminal"; terminal {
			var proc struct {
				Last *childExit `json:"last_exit"`
			}
			if err := c.blockMethod(ctx, t, "process", map[string]any{}, &proc); err != nil {
				return 0, err
			}
			if proc.Last != nil {
				payload, _ = json.Marshal(proc.Last)
				exit = proc.Last
			}
		}
	case "window":
		if err := c.rpc(ctx, "session.view", map[string]string{"session_id": t.Session}, nil); err != nil {
			return 0, err
		}
	}
	if payload == nil {
		payload, exit, err = c.ended(waitCtx, t, terminal)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
				return 0, fail(1, "wait timed out after %s: %v", in.str("for"), err)
			}
			return 0, err
		}
	}
	if in.on("json") {
		if _, err := fmt.Fprintf(in.out, "%s\n", payload); err != nil {
			return 0, err
		}
	}
	if exit != nil {
		return 0, exit.failure()
	}
	return 0, nil
}
