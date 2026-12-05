//go:build unix

package main

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// stats counts what the workers did and how it went, over the run and over
// the current sampling interval.
type stats struct {
	mu         sync.Mutex
	ops        map[string]int64
	expected   map[string]int64
	unexpected map[string]int64
	// This interval's API calls: how many, the slowest, and how many took
	// longer than slowCall.
	calls      int64
	slow       int64
	maxCall    time.Duration
	maxMethod  string
	intervalOp int64
}

const slowCall = time.Second

func newStats() *stats {
	return &stats{ops: map[string]int64{}, expected: map[string]int64{}, unexpected: map[string]int64{}}
}

func (s *stats) call(method string, d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if d > slowCall {
		s.slow++
	}
	if d > s.maxCall {
		s.maxCall, s.maxMethod = d, method
	}
}

func (s *stats) op(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ops[name]++
	s.intervalOp++
}

type interval struct {
	ops, calls, slow int64
	maxCall          time.Duration
	maxMethod        string
	unexpected       int64
}

// take returns this interval's counts and starts the next interval.
func (s *stats) take() interval {
	s.mu.Lock()
	defer s.mu.Unlock()
	iv := interval{ops: s.intervalOp, calls: s.calls, slow: s.slow, maxCall: s.maxCall, maxMethod: s.maxMethod}
	for _, n := range s.unexpected {
		iv.unexpected += n
	}
	s.intervalOp, s.calls, s.slow, s.maxCall, s.maxMethod = 0, 0, 0, 0, ""
	return iv
}

// check records the outcome of one step of worker and reports whether it
// succeeded. Errors that concurrent work explains are counted by code;
// every other error is logged. Errors after the work has stopped are the
// shutdown's, and are left out.
func (h *harness) check(worker, step string, err error) bool {
	if err == nil {
		h.stats.op(worker + "." + step)
		return true
	}
	if h.ctx.Err() != nil {
		return false
	}
	key := worker + "." + step
	if kind, ok := expectedKind(err); ok {
		h.stats.mu.Lock()
		h.stats.expected[key+" "+kind]++
		h.stats.mu.Unlock()
		return false
	}
	h.stats.mu.Lock()
	h.stats.unexpected[key]++
	h.stats.mu.Unlock()
	h.log.printf(key, "%v", err)
	return false
}

// raceMessages are the CLI's words for a target another worker removed
// first.
var raceMessages = []string{"not found", "no session", "no block", "no window", "does not match", "no such", "has no windows", "limit reached", "maximum of"}

func expectedKind(err error) (string, bool) {
	var a *apiError
	if errors.As(err, &a) && expected(err) {
		return a.Code, true
	}
	var c *cliError
	if errors.As(err, &c) {
		low := strings.ToLower(c.stderr)
		for _, m := range raceMessages {
			if strings.Contains(low, m) {
				return "cli " + m, true
			}
		}
	}
	return "", false
}

// report lists the counts, for the summary.
func (s *stats) report() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	list := func(title string, m map[string]int64) {
		keys := make([]string, 0, len(m))
		var total int64
		for k, n := range m {
			keys = append(keys, k)
			total += n
		}
		sort.Strings(keys)
		fmt.Fprintf(&b, "%s: %d\n", title, total)
		for _, k := range keys {
			fmt.Fprintf(&b, "  %-48s %d\n", k, m[k])
		}
	}
	list("Steps that succeeded", s.ops)
	list("Errors that concurrent work explains", s.expected)
	list("Unexpected errors (errors.log has the first of each)", s.unexpected)
	return b.String()
}

func (s *stats) unexpectedTotal() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for _, v := range s.unexpected {
		n += v
	}
	return n
}
