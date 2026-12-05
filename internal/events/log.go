// Package events publishes server changes without making PTY readers wait for
// clients. Sequence numbers are scoped to a running server and start at one.
package events

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const capacity = 512

type Event struct {
	Seq     uint64          `json:"seq"`
	Time    time.Time       `json:"time"`
	Kind    string          `json:"kind"`
	Session string          `json:"session_id,omitempty"`
	Block   string          `json:"block_id,omitempty"`
	Payload json.RawMessage `json:"payload"`
}
type Batch struct {
	Events []Event `json:"events"`
	Next   uint64  `json:"next"`
	Lost   bool    `json:"lost,omitempty"`
}
type Log struct {
	mu      sync.Mutex
	seq     uint64
	ring    [capacity]Event
	changed chan struct{}
	subs    map[*Sub]struct{}
}

// Sub receives every event emitted after it subscribed, in order, however
// far behind its reader falls, until it is closed.
type Sub struct {
	l     *Log
	queue []Event
	wake  chan struct{}
}

// Subscribe starts a subscription at the log's tail.
func (l *Log) Subscribe() *Sub {
	s := &Sub{l: l, wake: make(chan struct{}, 1)}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.subs == nil {
		l.subs = map[*Sub]struct{}{}
	}
	l.subs[s] = struct{}{}
	return s
}

// Wake is signaled when events arrive after a Take.
func (s *Sub) Wake() <-chan struct{} { return s.wake }

// Take returns the events that arrived since the last Take.
func (s *Sub) Take() []Event {
	s.l.mu.Lock()
	defer s.l.mu.Unlock()
	q := s.queue
	s.queue = nil
	return q
}

// Close ends the subscription.
func (s *Sub) Close() {
	s.l.mu.Lock()
	defer s.l.mu.Unlock()
	delete(s.l.subs, s)
	s.queue = nil
}

func (l *Log) Emit(kind, sessionID, blockID string, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e := Event{l.seq, time.Now().UTC(), kind, sessionID, blockID, b}
	l.ring[(l.seq-1)%capacity] = e
	for s := range l.subs {
		s.queue = append(s.queue, e)
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
	if l.changed != nil {
		close(l.changed)
		l.changed = nil
	}
}

// Tail returns a cursor for subscriptions that should only receive new events.
func (l *Log) Tail() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq
}

// Watch returns retained events after a cursor and a channel closed by the
// next append. Both are captured under one lock, so subscribers cannot miss
// an event between reading the ring and parking.
func (l *Log) Watch(after uint64) (Batch, <-chan struct{}) { return l.batch(after, "") }
func (l *Log) batch(after uint64, session string) (Batch, chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := Batch{Next: l.seq, Events: []Event{}}
	if after > l.seq {
		b.Lost = true
		after = 0
	}
	if l.seq-after > capacity {
		after = l.seq - capacity
		b.Lost = true
	}
	for seq := after + 1; seq <= l.seq; seq++ {
		e := l.ring[(seq-1)%capacity]
		if session == "" || e.Session == session {
			b.Events = append(b.Events, e)
		}
	}
	if l.changed == nil {
		l.changed = make(chan struct{})
	}
	return b, l.changed
}
func (l *Log) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != "GET" {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(405)
		_, _ = w.Write([]byte(`{"error":"GET required"}`))
		return
	}
	q := r.URL.Query()
	var after uint64
	if q.Has("after") {
		var err error
		after, err = strconv.ParseUint(q.Get("after"), 10, 64)
		if err != nil {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid event cursor"}`))
			return
		}
	} else {
		after = l.Tail()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	for {
		b, ch := l.batch(after, q.Get("session_id"))
		if q.Get("all") != "1" {
			// Without all, client presence events are left out, as Rex's
			// events command leaves them out.
			kept := b.Events[:0]
			for _, e := range b.Events {
				if !strings.HasPrefix(e.Kind, "client.joined") && !strings.HasPrefix(e.Kind, "client.left") {
					kept = append(kept, e)
				}
			}
			b.Events = kept
		}
		if b.Lost || len(b.Events) > 0 || q.Get("wait") != "1" || ctx.Err() != nil {
			_ = json.NewEncoder(w).Encode(b)
			return
		}
		after = b.Next
		select {
		case <-r.Context().Done():
			return
		case <-ctx.Done():
		case <-ch:
		}
	}
}
