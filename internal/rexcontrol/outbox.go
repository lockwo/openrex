package rexcontrol

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"sync"

	"github.com/coder/websocket"
)

// eventBacklogLimit is how many bytes of events, as Rex counts them (each
// event's payload, without the frame around it), a control connection may
// have waiting to be written. An event that would take the backlog past it
// ends the connection with 1008 and event backlog exceeded.
const eventBacklogLimit = 8 << 20

var errEventBacklog = errors.New("event backlog exceeded")

// outbox is a control connection's frames waiting to be written, in the
// order they are to go out. Like Rex, it waits for as long as the client
// takes to read: the backlog limit and the keepalive end a stuck one.
type outbox struct {
	mu     sync.Mutex
	frames []outFrame
	// backlog is the event bytes in frames.
	backlog int
	wake    chan struct{}
}

type outFrame struct {
	b []byte
	// counted is the bytes the frame adds to the backlog.
	counted int
}

func newOutbox() *outbox { return &outbox{wake: make(chan struct{}, 1)} }

func (o *outbox) push(f outFrame) error {
	o.mu.Lock()
	if f.counted > 0 && o.backlog+f.counted > eventBacklogLimit {
		o.mu.Unlock()
		return errEventBacklog
	}
	o.frames = append(o.frames, f)
	o.backlog += f.counted
	o.mu.Unlock()
	select {
	case o.wake <- struct{}{}:
	default:
	}
	return nil
}

// response queues a response. One larger than the frame limit goes out as
// a too_large error in its place.
func (o *outbox) response(r responseFrame) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(b) > frameLimit {
		if b, err = json.Marshal(responseFrame{Type: "response", ID: r.ID, Seq: r.Seq, Error: wireError{"too_large", "response exceeds the control frame limit", 413}}); err != nil {
			return err
		}
	}
	return o.push(outFrame{b: b})
}

// event queues an event frame, counting its payload toward the backlog.
func (o *outbox) event(seq uint64, payload any) error {
	p, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	b := make([]byte, 0, len(p)+48)
	b = append(b, `{"type":"event","seq":`...)
	b = strconv.AppendUint(b, seq, 10)
	b = append(b, `,"payload":`...)
	b = append(append(b, p...), '}')
	if len(b) > frameLimit {
		return errors.New("control event exceeds message limit")
	}
	return o.push(outFrame{b: b, counted: len(p)})
}

// run writes queued frames until ctx ends or a write fails, and then
// calls fail.
func (o *outbox) run(ctx context.Context, c *websocket.Conn, fail func()) {
	defer fail()
	for {
		select {
		case <-ctx.Done():
			return
		case <-o.wake:
		}
		for {
			o.mu.Lock()
			if len(o.frames) == 0 {
				o.frames = nil
				o.mu.Unlock()
				break
			}
			f := o.frames[0]
			o.frames[0] = outFrame{}
			o.frames = o.frames[1:]
			// As on Rex, an event leaves the backlog once it is taken to be
			// written.
			o.backlog -= f.counted
			o.mu.Unlock()
			if c.Write(ctx, websocket.MessageText, f.b) != nil {
				return
			}
		}
	}
}
