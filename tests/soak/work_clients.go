//go:build unix

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// viewerWorker is an app, over the socket, or the web client, over HTTP,
// that people open, look at and leave. Each visit bootstraps, attaches to
// a few sessions, streams up to three blocks' output, sometimes owns and
// resizes them, and drops and resumes a stream. A visit ends in one of
// three ways: the client closes; its connection drops and it comes back
// within the minute to resume the client and its streams; or it drops and
// never comes back, leaving the server to expire it.
func viewerWorker(h *harness, rng *rand.Rand, name string, v via) {
	for sleep(h.ctx, between(rng, time.Second, 5*time.Second)) {
		c, err := h.connect(h.ctx, v, "soak-"+name, "")
		if h.check(name, "connect", err) {
			visit(h, rng, name, v, c)
		}
	}
}

type target struct{ session, block string }

func visit(h *harness, rng *rand.Rand, name string, v via, c *control) {
	ctx := h.ctx
	list, err := c.sessions(ctx)
	if !h.check(name, "list", err) {
		c.close()
		return
	}
	ids := []string{}
	for _, i := range rng.Perm(len(list)) {
		if len(ids) < 1+rng.IntN(3) {
			ids = append(ids, list[i].ID)
		}
	}
	var boot struct {
		Attached []struct {
			View view `json:"view"`
		} `json:"attached_sessions"`
	}
	if !h.check(name, "bootstrap", c.do(ctx, "session.bootstrap", object{"event_scope": pick(rng, []string{"session", "all"}), "attach_session_ids": ids}, &boot)) {
		c.close()
		return
	}
	var all []target
	for _, a := range boot.Attached {
		for _, b := range a.View.blocks() {
			all = append(all, target{a.View.SessionID, b})
		}
	}
	var streams []*stream
	for _, i := range rng.Perm(len(all)) {
		if len(streams) >= 1+rng.IntN(3) {
			break
		}
		t := all[i]
		s, err := c.openStream(ctx, v, t.session, t.block, "terminal", "rex.data.terminal.v1")
		if !h.check(name, "stream", err) {
			continue
		}
		streams = append(streams, s)
		if chance(rng, 0.4) {
			h.check(name, "own", c.do(ctx, "session.own_block", object{"session_id": t.session, "block_ids": []string{t.block}, "mode": pick(rng, []string{"take", "request"})}, nil))
			h.check(name, "resize", c.terminal(ctx, "resize", t.session, t.block, object{"columns": 60 + rng.IntN(160), "rows": 20 + rng.IntN(50)}, nil))
		}
	}
	watch := func(d time.Duration) {
		deadline := time.Now().Add(d)
		for _, s := range streams {
			s.watch(ctx, time.Until(deadline))
		}
	}
	watch(between(rng, 3*time.Second, 20*time.Second))
	judged := map[*stream]bool{}
	for _, s := range streams {
		if !s.open() {
			judged[s] = true
			h.check(name, "stream_end", streamEnd(s))
		}
	}
	// resume resumes a stream that waits for it. One the server ended, or
	// whose RESUME it refused, has nothing to resume: Rex refuses its token
	// with 0x03, so its end is judged instead, once.
	resume := func(c *control, s *stream) {
		switch {
		case s.resumable():
			h.check(name, "resume_stream", resumeErr(ctx, h, c, s, s.resume(ctx, h, v)))
		case s.status != -1 && !judged[s]:
			judged[s] = true
			h.check(name, "stream_end", streamEnd(s))
		}
	}
	if len(streams) > 0 && chance(rng, 0.3) {
		// One stream's connection drops and resumes on its own.
		s := pick(rng, streams)
		if s.open() {
			s.drop()
			sleep(ctx, between(rng, 0, 2*time.Second))
			resume(c, s)
		}
	}
	switch r := rng.Float64(); {
	case r < 0.4:
		for _, s := range streams {
			s.close()
		}
		c.close()
		h.stats.op(name + ".close")
	case r < 0.8:
		tok := c.token
		for _, s := range streams {
			s.drop()
		}
		c.drop()
		sleep(ctx, between(rng, 0, 5*time.Second))
		c2, err := h.connect(ctx, v, "soak-"+name, tok)
		if !h.check(name, "reconnect", err) {
			return
		}
		if !c2.resumed && ctx.Err() == nil {
			h.check(name, "resume_client", errors.New("the server did not resume a client that dropped moments ago"))
		}
		for _, s := range streams {
			resume(c2, s)
		}
		watch(between(rng, 2*time.Second, 8*time.Second))
		for _, s := range streams {
			if s.ws != nil {
				s.close()
			}
		}
		c2.close()
	default:
		for _, s := range streams {
			s.drop()
		}
		c.drop()
		h.stats.op(name + ".abandon")
	}
}

// resumeErr judges a refused resume. A stream whose session or block went
// away while it was away is refused by design, as is one whose session was
// destroyed and brought back by an undo, which leaves no client attached;
// those refusals count as not_found.
//
// Rex refuses with 0x03 a RESUME that counts fewer bytes than it wrote, and
// one for a stream that more than 1 MiB of output piled up for while it was
// away (internal/server/data.go has the measurements). Both happen only
// while the block prints: bytes written just before the connection dropped
// never reach the client, which can't count them. Rex refused 1 to 5 of
// every 240 such resumes of streams of a block printing in bursts, over its
// socket and over HTTP, and none of a quiet block's. So a 0x03 for a stream
// that had a message in the second before its drop, or whose block printed
// a burst since, counts as printing. A block also prints a little without
// a burst, a prompt redrawn after a resize or a line another worker typed,
// and bytes of that the server wrote just before the drop never reach the
// client, which can't tell: when the server says the RESUME counted fewer
// bytes than it sent, the refusal is that same loss in flight. Any other
// refusal of a stream whose block still runs where it was, in a session the
// client is attached to, is a finding.
func resumeErr(ctx context.Context, h *harness, c *control, s *stream, err error) error {
	var r errRejected
	if !errors.As(err, &r) || (r != 0x01 && r != 0x03) {
		return err
	}
	gone := &apiError{Code: "not_found", Message: "the stream's block went away"}
	var blocks struct {
		Blocks []struct {
			ID string `json:"block_id"`
		} `json:"blocks"`
	}
	if lerr := c.do(ctx, "session.list_blocks", object{"session_id": s.session}, &blocks); lerr != nil {
		if expected(lerr) {
			return gone
		}
		return fmt.Errorf("%w; and session.list_blocks: %v", err, lerr)
	}
	found := false
	for _, b := range blocks.Blocks {
		found = found || b.ID == s.block
	}
	if !found {
		return gone
	}
	var clients struct {
		Clients []struct {
			ID string `json:"client_id"`
		} `json:"clients"`
	}
	if lerr := c.do(ctx, "session.list_clients", object{"session_id": s.session}, &clients); lerr != nil {
		return fmt.Errorf("%w; and session.list_clients: %v", err, lerr)
	}
	for _, cl := range clients.Clients {
		if cl.ID != c.id {
			continue
		}
		if r == 0x03 && (s.busy || h.printing.since(s.block, s.dropped)) {
			return &apiError{Code: "printing", Message: "the stream's block printed while its connection dropped or was away"}
		}
		why := h.rejectReason(s.block)
		if r == 0x03 && strings.Contains(why, "fewer than the") {
			return &apiError{Code: "printing", Message: "bytes the server wrote just before the drop never reached the client"}
		}
		return fmt.Errorf("%w, though its block still runs in its session and the client is attached there (%d bytes used; the server says: %s)", err, s.got.Load(), why)
	}
	return &apiError{Code: "not_found", Message: "the client is no longer attached to the stream's session"}
}

// rejectReason is the reason the server's debug log gave for its latest
// refusal of a handshake for a stream of block, or why it can't tell.
func (h *harness) rejectReason(block string) string {
	b, err := os.ReadFile(filepath.Join(h.o.out, "server.log"))
	if err != nil {
		return err.Error()
	}
	why := "nothing in server.log"
	for line := range strings.Lines(string(b)) {
		if strings.Contains(line, "data handshake rejected") && strings.Contains(line, block) {
			why = strings.TrimSpace(line)
		}
	}
	return why
}

// streamEnd judges a stream the server ended while it was watched: its
// block closing ends it by design, and anything else is a finding.
func streamEnd(s *stream) error {
	if s.status == 4000 {
		return &apiError{Code: "not_found", Message: "the stream's block closed"}
	}
	return fmt.Errorf("the server ended a stream of %s with status %d", s.block, s.status)
}

// subscriberWorker is a monitor that keeps one connection open for the
// whole run, over HTTP, receiving every event the server sends. Every few
// minutes its connection drops and it resumes. It reports a stall when no
// event arrives for three minutes while the work runs.
func subscriberWorker(h *harness, rng *rand.Rand) {
	ctx := h.ctx
	var c *control
	defer func() {
		if c != nil {
			c.close()
		}
	}()
	var last int64
	lastChange := time.Now()
	nextDrop := time.Now().Add(between(rng, 3*time.Minute, 10*time.Minute))
	for sleep(ctx, 5*time.Second) {
		if c == nil || c.isClosed() || time.Now().After(nextDrop) {
			tok := ""
			if c != nil {
				tok = c.token
				c.drop()
			}
			var err error
			if c, err = h.connect(ctx, viaHTTP, "soak-subscriber", tok); !h.check("subscriber", "connect", err) {
				c = nil
				continue
			}
			nextDrop = time.Now().Add(between(rng, 3*time.Minute, 10*time.Minute))
			if !c.resumed && !h.check("subscriber", "attach_all", c.do(ctx, "session.attach_all", object{"event_scope": "all"}, nil)) {
				continue
			}
			last, lastChange = 0, time.Now()
		}
		if n := c.events.Load(); n != last {
			last, lastChange = n, time.Now()
		} else if time.Since(lastChange) > 3*time.Minute {
			h.check("subscriber", "events", fmt.Errorf("no event for %s", time.Since(lastChange).Round(time.Second)))
			lastChange = time.Now()
		}
	}
}

// eventsWorker runs openrex events, for the whole server, every event, or
// one session, reads what it prints for a while, and stops it with SIGTERM
// or, a third of the time, SIGKILL.
func eventsWorker(h *harness, rng *rand.Rand) {
	for sleep(h.ctx, between(rng, time.Second, 10*time.Second)) {
		args := pick(rng, [][]string{{"events", "--json"}, {"events", "--json", "--all"}, {"events", "-s", "soak-out"}, {"events", "--all"}})
		cmd := h.cliCommand(h.ctx, args...)
		out, err := cmd.StdoutPipe()
		if !h.check("events", "start", err) {
			continue
		}
		if !h.check("events", "start", cmd.Start()) {
			continue
		}
		h.procs.add(cmd)
		lines := make(chan int, 1)
		go func() {
			n := 0
			sc := bufio.NewScanner(out)
			sc.Buffer(make([]byte, 1<<20), 4<<20)
			for sc.Scan() {
				n++
			}
			lines <- n
		}()
		sleep(h.ctx, between(rng, 5*time.Second, 40*time.Second))
		killed := chance(rng, 1.0/3)
		if killed {
			_ = cmd.Process.Kill()
		} else {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		n := <-lines
		err = cmd.Wait()
		h.procs.remove(cmd)
		var exit *exec.ExitError
		switch {
		case killed || h.ctx.Err() != nil:
		case errors.As(err, &exit) && exit.Sys().(syscall.WaitStatus).Signaled():
		case errors.As(err, &exit) && (exit.ExitCode() == 130 || exit.ExitCode() == 143):
		case err != nil:
			h.check("events", "run", fmt.Errorf("openrex %v: %w", args, err))
			continue
		}
		if n == 0 && slices.Contains(args, "--all") && h.ctx.Err() == nil {
			h.check("events", "run", fmt.Errorf("openrex %v printed no events", args))
			continue
		}
		h.stats.op("events.run")
	}
}
