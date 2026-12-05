//go:build unix

package main

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// soak runs the work for the run's duration, sampling as it goes, then
// drains and stops the server and writes the summary. It returns the exit
// status.
func (h *harness) soak(parent context.Context) int {
	start := time.Now()
	smp, err := newSampler(h, start)
	if err != nil {
		fmt.Fprintln(os.Stderr, "soak:", err)
		return 1
	}
	defer smp.close()
	// h.ctx is set once, before anything reads it: it ends when the work
	// should stop.
	ctx, cancel := context.WithTimeout(parent, h.o.duration)
	defer cancel()
	h.ctx = ctx
	if err := smp.connect(parent); err != nil {
		fmt.Fprintln(os.Stderr, "soak: sampler:", err)
		return 1
	}
	// The probe session holds the shell that the latency probes capture and
	// type into. It lasts the whole run.
	var probe created
	if err := smp.c.do(parent, "session.create", object{"label": "soak-probe", "initial_windows": []any{object{"layout": shellNode()}}}, &probe); err != nil {
		fmt.Fprintln(os.Stderr, "soak: probe session:", err)
		return 1
	}
	smp.probe.session, smp.probe.block = probe.SessionID, probe.firstBlock()
	if err := smp.c.do(parent, "session.attach", object{"session_id": probe.SessionID}, nil); err != nil {
		fmt.Fprintln(os.Stderr, "soak: probe session:", err)
		return 1
	}
	time.Sleep(2 * time.Second) // the probe shell's first prompt
	baseline := smp.take(parent, "baseline")
	smp.profile("baseline")
	printSample(baseline)

	var wg sync.WaitGroup
	for i, w := range workers {
		if h.o.workers != "" && !slices.Contains(strings.Split(h.o.workers, ","), w.name) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					h.log.printf(w.name, "panic: %v\n%s", r, debug.Stack())
					h.stats.mu.Lock()
					h.stats.unexpected[w.name+" panic"]++
					h.stats.mu.Unlock()
				}
			}()
			w.run(h, rand.New(rand.NewPCG(h.o.seed, uint64(i+1))))
		}()
	}
	died := false
	tick := time.NewTicker(h.o.interval)
	warm := false
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-h.exited:
			died = true
			cancel()
			break loop
		case <-tick.C:
		}
		if ctx.Err() != nil {
			break loop
		}
		phase := "measure"
		if time.Since(start) < h.o.warmup {
			phase = "warmup"
		} else if !warm {
			warm = true
			smp.profile("warm")
		}
		printSample(smp.take(parent, phase))
	}
	tick.Stop()
	fmt.Println("soak: stopping the work")
	stopped := make(chan struct{})
	go func() { wg.Wait(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(90 * time.Second):
		h.log.printf("harness", "workers still running 90s after the work stopped")
		h.procs.killAll()
	}
	interrupted := parent.Err() != nil
	var end, drained sample
	if !died && !interrupted {
		end = smp.take(parent, "end")
		smp.profile("end")
		printSample(end)
		drained = h.drainAll(parent, smp)
		printSample(drained)
	}
	stop := h.stopServer(died)
	sum := summarize(h, smp.samples, baseline, end, drained, stop)
	_ = os.WriteFile(filepath.Join(h.o.out, "summary.txt"), []byte(sum.text), 0o600)
	fmt.Print(sum.text)
	switch {
	case interrupted:
		fmt.Println("soak: interrupted; the summary covers the samples so far")
		return 130
	case !sum.ok:
		return 1
	}
	return 0
}

// drainAll destroys every session but the probe's, waits for what the
// server keeps for a minute to expire, and samples the drained server.
func (h *harness) drainAll(ctx context.Context, smp *sampler) sample {
	fmt.Printf("soak: draining for %s\n", h.o.drain)
	var list struct {
		Sessions []struct {
			ID string `json:"session_id"`
		} `json:"sessions"`
	}
	if err := smp.c.do(ctx, "session.list", object{}, &list); err != nil {
		h.log.printf("drain", "session.list: %v", err)
	}
	for _, s := range list.Sessions {
		if s.ID == smp.probe.session {
			continue
		}
		if err := smp.c.do(ctx, "session.destroy", object{"session_id": s.ID}, nil); err != nil && !expected(err) {
			h.log.printf("drain", "destroy %s: %v", s.ID, err)
		}
	}
	_ = smp.c.do(ctx, "com.superlogical.terminal.clear", object{"session_id": smp.probe.session, "block_id": smp.probe.block, "method": "clear", "args": object{}}, nil)
	select {
	case <-ctx.Done():
	case <-time.After(h.o.drain):
	}
	d := smp.take(ctx, "drained")
	smp.profile("drained")
	return d
}

// stopResult is how the server stopped.
type stopResult struct {
	err       string // how it failed, or ""
	leftovers []int  // processes it started that outlived it
}

// stopServer stops the server with SIGTERM, as a person or a service
// manager would, and checks that it exits cleanly and takes its terminals
// with it.
func (h *harness) stopServer(died bool) stopResult {
	var r stopResult
	pid := h.server.Process.Pid
	before := descendantPIDs(pid)
	if died {
		r.err = "the server exited during the run: " + h.server.ProcessState.String()
	} else {
		_ = h.server.Process.Signal(syscall.SIGTERM)
		select {
		case <-h.exited:
			if !h.server.ProcessState.Success() {
				r.err = "the server exited with " + h.server.ProcessState.String() + " after SIGTERM"
			}
		case <-time.After(30 * time.Second):
			r.err = "the server was still running 30s after SIGTERM"
			if h.pprof != "" {
				if b, err := pprofGet(h.pprof, "/debug/pprof/goroutine?debug=2"); err == nil {
					_ = os.WriteFile(filepath.Join(h.o.out, "goroutines-stuck.txt"), b, 0o600)
				}
			}
			_ = h.server.Process.Kill()
			<-h.exited
		}
	}
	time.Sleep(2 * time.Second)
	for _, p := range before {
		if syscall.Kill(p, 0) == nil {
			r.leftovers = append(r.leftovers, p)
			_ = syscall.Kill(p, syscall.SIGKILL)
		}
	}
	return r
}

// descendantPIDs lists the processes under pid.
func descendantPIDs(pid int) []int {
	children := map[int][]int{}
	for _, l := range psLines() {
		children[l.ppid] = append(children[l.ppid], l.pid)
	}
	var out []int
	for queue := []int{pid}; len(queue) > 0; queue = queue[1:] {
		for _, c := range children[queue[0]] {
			out = append(out, c)
			queue = append(queue, c)
		}
	}
	return out
}

func printSample(s sample) {
	fmt.Printf("%7s %-8s rss=%dMB goroutines=%d heap=%dMB fds=%d procs=%d sessions=%d blocks=%d clients=%d ls=%.1fms capture=%.1fms send=%.1fms cli-ls=%.0fms ops=%d slow=%d max=%.0fms(%s) unexpected=%d\n",
		s.Elapsed, s.Phase, s.RSSKB/1024, s.Goroutines, s.HeapAlloc/1024, s.FDs, s.Procs, s.Sessions, s.Blocks, s.Clients,
		s.APIList, s.APICapture, s.APISend, s.CLIList, s.Ops, s.SlowCalls, s.MaxCallMS, s.MaxCallMethod, s.Unexpected)
}

// created is session.create's result.
type created struct {
	SessionID string `json:"session_id"`
	Windows   []struct {
		BlockIDs []string `json:"block_ids"`
	} `json:"initial_windows"`
}

func (c created) firstBlock() string {
	if len(c.Windows) == 0 || len(c.Windows[0].BlockIDs) == 0 {
		return ""
	}
	return c.Windows[0].BlockIDs[0]
}
