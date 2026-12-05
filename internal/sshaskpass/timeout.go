package sshaskpass

import (
	"context"
	"sync"
	"time"
)

var questionClock = struct {
	sync.Mutex
	active  int
	since   time.Time
	paused  time.Duration
	changed chan struct{}
}{changed: make(chan struct{})}

func pauseTimeouts() func() {
	q := &questionClock
	q.Lock()
	if q.active == 0 {
		q.since = time.Now()
	}
	q.active++
	close(q.changed)
	q.changed = make(chan struct{})
	q.Unlock()
	return func() {
		q.Lock()
		q.active--
		if q.active == 0 {
			q.paused += time.Since(q.since)
		}
		close(q.changed)
		q.changed = make(chan struct{})
		q.Unlock()
	}
}

func clockSnapshot() (time.Duration, bool, <-chan struct{}) {
	q := &questionClock
	q.Lock()
	defer q.Unlock()
	paused := q.paused
	if q.active > 0 {
		paused += time.Since(q.since)
	}
	return paused, q.active > 0, q.changed
}

type questionTimeout struct {
	context.Context
	duration time.Duration
}

func (c *questionTimeout) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *questionTimeout) Err() error {
	if c.Context.Err() == nil {
		return nil
	}
	return context.Cause(c.Context)
}

// WithTimeout counts time spent connecting, not time spent answering ssh.
// Parent cancellation still stops a pending question immediately.
func WithTimeout(parent context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(parent)
	c := &questionTimeout{ctx, d}
	start := time.Now()
	initial, _, _ := clockSnapshot()
	go func() {
		for {
			paused, asking, changed := clockSnapshot()
			remaining := d - time.Since(start) + (paused - initial)
			if remaining <= 0 {
				cancel(context.DeadlineExceeded)
				return
			}
			var tick <-chan time.Time
			var timer *time.Timer
			if !asking {
				timer = time.NewTimer(remaining)
				tick = timer.C
			}
			select {
			case <-ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				return
			case <-changed:
			case <-tick:
			}
			if timer != nil {
				timer.Stop()
			}
		}
	}()
	return c, func() { cancel(context.Canceled) }
}

// Timeout is the connection's configured allowance, also passed to ssh.
func Timeout(ctx context.Context) time.Duration {
	if c, ok := ctx.(*questionTimeout); ok {
		return c.duration
	}
	if deadline, ok := ctx.Deadline(); ok {
		return time.Until(deadline)
	}
	return 0
}
