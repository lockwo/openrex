//go:build unix

package main

import (
	"bufio"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// metric is one column the summary judges, with how much it may drift
// over the measured part of the run: abs in its own unit or rel of its
// mean, whichever is larger.
type metric struct {
	name, unit string
	get        func(sample) float64
	abs, rel   float64
	latency    bool // judged on its spread as well as its slope
	info       bool // reported but not judged
}

var metrics = []metric{
	{name: "goroutines", get: func(s sample) float64 { return float64(s.Goroutines) }, abs: 25, rel: 0.10},
	{name: "heap_alloc", unit: "MiB", get: func(s sample) float64 { return float64(s.HeapAlloc) / 1024 }, abs: 8, rel: 0.15},
	{name: "heap_inuse", unit: "MiB", get: func(s sample) float64 { return float64(s.HeapInuse) / 1024 }, abs: 8, rel: 0.15},
	// The runtime's total from the OS only rises: it is the high-water mark.
	{name: "go_sys", unit: "MiB", get: func(s sample) float64 { return float64(s.Sys) / 1024 }, info: true},
	{name: "rss", unit: "MiB", get: func(s sample) float64 { return float64(s.RSSKB) / 1024 }, abs: 32, rel: 0.20},
	{name: "fds", get: func(s sample) float64 { return float64(s.FDs) }, abs: 10, rel: 0.10},
	{name: "threads", get: func(s sample) float64 { return float64(s.Threads) }, abs: 5, rel: 0.20},
	{name: "procs", get: func(s sample) float64 { return float64(s.Procs) }, abs: 4, rel: 0.20},
	{name: "sessions", get: func(s sample) float64 { return float64(s.Sessions) }, abs: 3, rel: 0.5},
	{name: "blocks", get: func(s sample) float64 { return float64(s.Blocks) }, abs: 6, rel: 0.5},
	{name: "clients", get: func(s sample) float64 { return float64(s.Clients) }, abs: 4, rel: 0.5},
	{name: "api_ls", unit: "ms", get: func(s sample) float64 { return s.APIList }, abs: 5, rel: 0.5, latency: true},
	{name: "api_capture", unit: "ms", get: func(s sample) float64 { return s.APICapture }, abs: 5, rel: 0.5, latency: true},
	{name: "api_send", unit: "ms", get: func(s sample) float64 { return s.APISend }, abs: 5, rel: 0.5, latency: true},
	{name: "cli_ls", unit: "ms", get: func(s sample) float64 { return s.CLIList }, abs: 25, rel: 0.5, latency: true},
	{name: "cli_capture", unit: "ms", get: func(s sample) float64 { return s.CLICapture }, abs: 25, rel: 0.5, latency: true},
	{name: "cli_send", unit: "ms", get: func(s sample) float64 { return s.CLISend }, abs: 25, rel: 0.5, latency: true},
}

type summary struct {
	text string
	ok   bool
}

// summarize judges the samples: each metric's least-squares slope over the
// measured samples, its drift over that span against the metric's
// tolerance, the drained server against the baseline, how the server
// stopped, and the unexpected errors.
func summarize(h *harness, samples []sample, baseline, end, drained sample, stop stopResult) summary {
	var b strings.Builder
	ok := true
	var measured []sample
	for _, s := range samples {
		if s.Phase == "measure" {
			measured = append(measured, s)
		}
	}
	fmt.Fprintf(&b, "\nOpenRex soak: %s, seed %d, %d samples every %s, warm-up %s\n", h.o.openrex, h.o.seed, len(samples), h.o.interval, h.o.warmup)
	if len(measured) < 3 {
		fmt.Fprintf(&b, "Too few samples after the warm-up to judge (%d).\n", len(measured))
		ok = false
	} else {
		span := measured[len(measured)-1].Elapsed - measured[0].Elapsed
		fmt.Fprintf(&b, "Measured %s after the warm-up (%d samples).\n\n", span.Round(time.Second), len(measured))
		fmt.Fprintf(&b, "%-12s %10s %10s %10s %10s %12s %12s  %s\n", "metric", "first", "last", "mean", "max", "slope/h", "drift", "verdict")
		for _, m := range metrics {
			xs, ys := make([]float64, 0, len(measured)), make([]float64, 0, len(measured))
			for _, s := range measured {
				if y := m.get(s); y >= 0 {
					xs = append(xs, s.Elapsed.Hours())
					ys = append(ys, y)
				}
			}
			if len(ys) < 3 {
				continue
			}
			slope, mean := fit(xs, ys)
			drift := slope * span.Hours()
			tol := math.Max(m.abs, m.rel*math.Abs(mean))
			verdict := "flat"
			switch {
			case m.info:
				verdict = "not judged"
			case drift > tol:
				verdict = "GROWS"
				ok = false
			case drift < -tol:
				verdict = "falls"
			}
			// A stall shows as samples far above the typical one.
			if m.latency {
				p50, mx := quantile(ys, 0.5), maxOf(ys)
				if mx > 20*math.Max(p50, 1) && mx > 1000 {
					verdict += fmt.Sprintf(", spike %.0f%s", mx, m.unit)
				}
			}
			first, last := mean3(ys[:3]), mean3(ys[len(ys)-3:])
			if !m.info {
				verdict += fmt.Sprintf(" (tolerance %.1f%s)", tol, m.unit)
			}
			fmt.Fprintf(&b, "%-12s %10.1f %10.1f %10.1f %10.1f %12.2f %12.2f  %s\n", m.name, first, last, mean, maxOf(ys), slope, drift, verdict)
		}
		var slow int64
		var worst sample
		for _, s := range measured {
			slow += s.SlowCalls
			if s.MaxCallMS > worst.MaxCallMS {
				worst = s
			}
		}
		fmt.Fprintf(&b, "\nWorkers' API calls over %s: %d, the slowest %.0fms (%s at %s).\n", slowCall, slow, worst.MaxCallMS, worst.MaxCallMethod, worst.Elapsed)
	}
	if drained.Phase == "drained" {
		fmt.Fprintf(&b, "\nDrained server against the baseline (both hold only the probe session):\n")
		row := func(name string, base, now int64, slack int64) {
			v := "ok"
			if now > base+slack {
				v = "HOLDS MORE"
				ok = false
			}
			fmt.Fprintf(&b, "  %-11s %8d -> %8d  %s\n", name, base, now, v)
		}
		row("goroutines", baseline.Goroutines, drained.Goroutines, 10)
		row("fds", baseline.FDs, drained.FDs, 5)
		row("procs", baseline.Procs, drained.Procs, 0)
		row("sessions", baseline.Sessions, drained.Sessions, 0)
		row("blocks", baseline.Blocks, drained.Blocks, 0)
		row("clients", baseline.Clients, drained.Clients, 0)
		row("heap_kib", baseline.HeapAlloc, drained.HeapAlloc, 8<<10)
		fmt.Fprintf(&b, "  %-11s %8d -> %8d\n", "rss_kib", baseline.RSSKB, drained.RSSKB)
		if h.pprof != "" {
			if g := grownStacks(filepath.Join(h.o.out, "goroutines-baseline-grouped.txt"), filepath.Join(h.o.out, "goroutines-drained-grouped.txt")); g != "" {
				fmt.Fprintf(&b, "  goroutines the drained server has more of than the baseline:\n%s", g)
			}
		}
	}
	if stop.err != "" {
		fmt.Fprintf(&b, "\nStopping: %s\n", stop.err)
		ok = false
	} else {
		fmt.Fprintf(&b, "\nStopping: the server exited cleanly after SIGTERM.\n")
	}
	if len(stop.leftovers) > 0 {
		fmt.Fprintf(&b, "Processes the server started that outlived it: %v\n", stop.leftovers)
		ok = false
	}
	fmt.Fprintf(&b, "\n%s", h.stats.report())
	if h.stats.unexpectedTotal() > 0 {
		ok = false
	}
	if ok {
		fmt.Fprintf(&b, "\nPASS\n")
	} else {
		fmt.Fprintf(&b, "\nFAIL\n")
	}
	return summary{b.String(), ok}
}

// fit returns the least-squares slope of ys over xs, and the mean of ys.
func fit(xs, ys []float64) (slope, mean float64) {
	var mx, my float64
	for i := range xs {
		mx += xs[i]
		my += ys[i]
	}
	n := float64(len(xs))
	mx /= n
	my /= n
	var sxy, sxx float64
	for i := range xs {
		sxy += (xs[i] - mx) * (ys[i] - my)
		sxx += (xs[i] - mx) * (xs[i] - mx)
	}
	if sxx == 0 {
		return 0, my
	}
	return sxy / sxx, my
}

func quantile(v []float64, q float64) float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	return s[int(q*float64(len(s)-1))]
}

func maxOf(v []float64) float64 {
	m := math.Inf(-1)
	for _, x := range v {
		m = math.Max(m, x)
	}
	return m
}

func mean3(v []float64) float64 {
	var t float64
	for _, x := range v {
		t += x
	}
	return t / float64(len(v))
}

var stackHeader = regexp.MustCompile(`^(\d+) @`)

// grownStacks compares two grouped goroutine profiles and describes the
// stacks the second has more of, by their innermost OpenRex frames.
func grownStacks(before, after string) string {
	a, b := stacks(before), stacks(after)
	type grown struct {
		key  string
		n, m int
	}
	var out []grown
	for k, m := range b {
		if n := a[k]; m > n {
			out = append(out, grown{k, n, m})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].m-out[i].n > out[j].m-out[j].n })
	var s strings.Builder
	for i, g := range out {
		if i == 10 {
			break
		}
		fmt.Fprintf(&s, "    %d -> %d  %s\n", g.n, g.m, g.key)
	}
	return s.String()
}

// stacks reads a goroutine?debug=1 profile into counts by stack, each
// stack named by its frames' functions.
func stacks(path string) map[string]int {
	out := map[string]int{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	n := 0
	var frames, all []string
	flush := func() {
		if n > 0 {
			if len(frames) == 0 && len(all) > 0 {
				frames = all[max(0, len(all)-2):]
			}
			out[strings.Join(frames, " < ")] += n
		}
		n, frames, all = 0, nil, nil
	}
	for sc.Scan() {
		line := sc.Text()
		if m := stackHeader.FindStringSubmatch(line); m != nil {
			flush()
			n, _ = strconv.Atoi(m[1])
			continue
		}
		// Frames look like "#	0x1234	pkg.func+0x56	/path/file.go:78".
		if f := strings.Fields(line); n > 0 && len(f) >= 3 && f[0] == "#" {
			fn := f[2]
			if i := strings.LastIndex(fn, "+0x"); i > 0 {
				fn = fn[:i]
			}
			all = append(all, fn)
			if strings.Contains(fn, "openrex") && len(frames) < 3 {
				frames = append(frames, strings.TrimPrefix(fn, "github.com/lockwo/openrex/"))
			}
		}
	}
	flush()
	return out
}
