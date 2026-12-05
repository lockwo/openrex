//go:build unix

package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// sample is one row of samples.csv.
type sample struct {
	Elapsed    time.Duration
	Phase      string // warmup, measure, end or drained
	RSSKB      int64
	Threads    int64
	FDs        int64
	Procs      int64 // processes under the server
	Goroutines int64
	HeapAlloc  int64 // live heap after a forced GC, KiB
	HeapInuse  int64
	HeapSys    int64
	Sys        int64 // everything the Go runtime has from the OS, KiB
	StackInuse int64
	Sessions   int64
	Windows    int64
	Blocks     int64
	Clients    int64
	// Medians of the probes, in milliseconds.
	APIList, APICapture, APISend float64
	CLIList, CLICapture, CLISend float64
	// The workers' API calls since the last sample.
	Ops, Calls, SlowCalls int64
	MaxCallMS             float64
	MaxCallMethod         string
	Unexpected            int64
	Pressure              int64
}

var columns = []string{"elapsed_s", "phase", "rss_kb", "threads", "fds", "procs", "goroutines", "heap_alloc_kb", "heap_inuse_kb", "heap_sys_kb", "go_sys_kb", "stack_inuse_kb",
	"sessions", "windows", "blocks", "clients", "api_ls_ms", "api_capture_ms", "api_send_ms", "cli_ls_ms", "cli_capture_ms", "cli_send_ms",
	"ops", "calls", "slow_calls", "max_call_ms", "max_call_method", "unexpected_total", "vm_pressure"}

func (s sample) record() []string {
	i := func(v int64) string { return strconv.FormatInt(v, 10) }
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }
	return []string{strconv.FormatFloat(s.Elapsed.Seconds(), 'f', 0, 64), s.Phase, i(s.RSSKB), i(s.Threads), i(s.FDs), i(s.Procs), i(s.Goroutines),
		i(s.HeapAlloc), i(s.HeapInuse), i(s.HeapSys), i(s.Sys), i(s.StackInuse), i(s.Sessions), i(s.Windows), i(s.Blocks), i(s.Clients),
		f(s.APIList), f(s.APICapture), f(s.APISend), f(s.CLIList), f(s.CLICapture), f(s.CLISend),
		i(s.Ops), i(s.Calls), i(s.SlowCalls), f(s.MaxCallMS), s.MaxCallMethod, i(s.Unexpected), i(s.Pressure)}
}

// sampler takes the samples, through a control connection of its own that
// sees every session.
type sampler struct {
	h       *harness
	c       *control
	start   time.Time
	csv     *csv.Writer
	file    *os.File
	samples []sample
	probe   struct{ session, block string }
}

func newSampler(h *harness, start time.Time) (*sampler, error) {
	f, err := os.Create(filepath.Join(h.o.out, "samples.csv"))
	if err != nil {
		return nil, err
	}
	s := &sampler{h: h, start: start, file: f, csv: csv.NewWriter(f)}
	_ = s.csv.Write(columns)
	s.csv.Flush()
	return s, nil
}

// connect opens the sampler's connection, attached to every session for
// listing and to the probe session for its terminal.
func (s *sampler) connect(ctx context.Context) error {
	if s.c != nil {
		s.c.close()
	}
	c, err := s.h.connect(ctx, viaSocket, "soak-sampler", "")
	if err != nil {
		return err
	}
	s.c = c
	if err := c.do(ctx, "session.attach_all", object{"event_scope": "session"}, nil); err != nil {
		return err
	}
	if s.probe.session != "" {
		return c.do(ctx, "session.attach", object{"session_id": s.probe.session}, nil)
	}
	return nil
}

func (s *sampler) close() {
	if s.c != nil {
		s.c.close()
	}
	s.csv.Flush()
	_ = s.file.Close()
}

// take samples the server now, records the sample and returns it.
func (s *sampler) take(ctx context.Context, phase string) sample {
	h := s.h
	pid := h.server.Process.Pid
	sm := sample{Elapsed: time.Since(s.start).Round(time.Second), Phase: phase}
	sm.RSSKB = psField(pid, "rss=")
	sm.Threads = threads(pid)
	sm.FDs = int64(len(openFiles(pid))) - 1
	sm.Procs = descendants(pid)
	if h.pprof != "" {
		sm.Goroutines = goroutines(h.pprof)
		m := heapStats(h.pprof)
		sm.HeapAlloc, sm.HeapInuse, sm.HeapSys, sm.Sys, sm.StackInuse = m["HeapAlloc"]/1024, m["HeapInuse"]/1024, m["HeapSys"]/1024, m["Sys"]/1024, m["Stack"]/1024
	}
	if s.c == nil || !s.alive() {
		if err := s.connect(ctx); err != nil {
			h.log.printf("sampler", "reconnect: %v", err)
		}
	}
	if s.c != nil {
		s.count(ctx, &sm)
		if s.probe.block != "" {
			sm.APIList, sm.APICapture, sm.APISend = s.apiProbes(ctx)
			sm.CLIList, sm.CLICapture, sm.CLISend = s.cliProbes(ctx)
		}
	}
	iv := h.stats.take()
	sm.Ops, sm.Calls, sm.SlowCalls, sm.MaxCallMS, sm.MaxCallMethod, sm.Unexpected = iv.ops, iv.calls, iv.slow, ms(iv.maxCall), iv.maxMethod, h.stats.unexpectedTotal()
	sm.Pressure = pressure()
	s.samples = append(s.samples, sm)
	_ = s.csv.Write(sm.record())
	s.csv.Flush()
	return sm
}

func (s *sampler) alive() bool {
	select {
	case <-s.c.done:
		return false
	default:
		return true
	}
}

// count counts the server's sessions, windows, blocks and clients.
func (s *sampler) count(ctx context.Context, sm *sample) {
	var list struct {
		Sessions []struct {
			ID string `json:"session_id"`
		} `json:"sessions"`
	}
	if err := s.c.do(ctx, "session.list", object{}, &list); err != nil {
		s.h.log.printf("sampler", "session.list: %v", err)
		return
	}
	sm.Sessions = int64(len(list.Sessions))
	for _, se := range list.Sessions {
		var blocks struct {
			Blocks []struct {
				Window string `json:"window_id"`
			} `json:"blocks"`
		}
		if s.c.do(ctx, "session.list_blocks", object{"session_id": se.ID}, &blocks) != nil {
			continue
		}
		windows := map[string]bool{}
		for _, b := range blocks.Blocks {
			if b.Window != "" {
				windows[b.Window] = true
			}
		}
		sm.Blocks += int64(len(blocks.Blocks))
		sm.Windows += int64(len(windows))
	}
	var clients struct {
		Clients []json.RawMessage `json:"clients"`
	}
	if s.c.do(ctx, "client.list", object{}, &clients) == nil {
		sm.Clients = int64(len(clients.Clients))
	}
}

// apiProbes times ls, capture and send through the API, five times each,
// and returns the medians.
func (s *sampler) apiProbes(ctx context.Context) (ls, capture, send float64) {
	block := object{"session_id": s.probe.session, "block_id": s.probe.block}
	timed := func(method string, payload any) float64 {
		var t []float64
		for range 5 {
			start := time.Now()
			if _, err := s.c.call(ctx, method, payload); err != nil {
				s.h.log.printf("sampler", "%s: %v", method, err)
				return -1
			}
			t = append(t, ms(time.Since(start)))
		}
		return median(t)
	}
	ls = timed("session.list", object{})
	capture = timed("com.superlogical.terminal.format", with(block, "method", "format", "args", object{"format": "text", "max_bytes": 65536}))
	send = timed("com.superlogical.terminal.write", with(block, "method", "write", "args", object{"data": ": probe\n"}))
	return
}

// cliProbes times the same through the CLI, three times each, process
// start included.
func (s *sampler) cliProbes(ctx context.Context) (ls, capture, send float64) {
	timed := func(args ...string) float64 {
		var t []float64
		for range 3 {
			start := time.Now()
			if _, err := s.h.cliOutput(ctx, args...); err != nil {
				s.h.log.printf("sampler", "%v", err)
				return -1
			}
			t = append(t, ms(time.Since(start)))
		}
		return median(t)
	}
	ls = timed("ls")
	capture = timed("capture", "-b", s.probe.block, "--trim")
	send = timed("send", "-b", s.probe.block, "--enter", ": cli probe")
	return
}

// profile saves the server's goroutines, heap and open files under name.
func (s *sampler) profile(name string) {
	h := s.h
	if h.pprof != "" {
		for _, p := range []struct{ path, file string }{
			{"/debug/pprof/goroutine?debug=2", "goroutines-" + name + ".txt"},
			{"/debug/pprof/goroutine?debug=1", "goroutines-" + name + "-grouped.txt"},
			{"/debug/pprof/heap?gc=1", "heap-" + name + ".pb.gz"},
		} {
			if b, err := pprofGet(h.pprof, p.path); err == nil {
				_ = os.WriteFile(filepath.Join(h.o.out, p.file), b, 0o600)
			}
		}
	}
	_ = os.WriteFile(filepath.Join(h.o.out, "fds-"+name+".txt"), []byte(strings.Join(openFiles(h.server.Process.Pid), "\n")+"\n"), 0o600)
}

func with(base object, kv ...any) object {
	o := object{}
	for k, v := range base {
		o[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		o[kv[i].(string)] = kv[i+1]
	}
	return o
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func median(v []float64) float64 {
	if len(v) == 0 {
		return -1
	}
	sort.Float64s(v)
	return v[len(v)/2]
}

func psField(pid int, field string) int64 {
	out, err := exec.Command("ps", "-o", field, "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return -1
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return n
}

func threads(pid int) int64 {
	if runtime.GOOS == "linux" {
		e, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
		if err != nil {
			return -1
		}
		return int64(len(e))
	}
	out, err := exec.Command("ps", "-M", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return -1
	}
	return int64(strings.Count(string(out), "\n")) - 1
}

// openFiles lists the process's open files as lsof prints them, the header
// first.
func openFiles(pid int) []string {
	out, err := exec.Command("lsof", "-n", "-P", "-p", strconv.Itoa(pid)).Output()
	if err != nil && len(out) == 0 {
		return nil
	}
	return strings.Split(strings.TrimRight(string(out), "\n"), "\n")
}

// descendants counts the processes under pid.
func descendants(pid int) int64 { return int64(len(descendantPIDs(pid))) }

type psLine struct{ pid, ppid int }

// psLines lists every process with its parent.
func psLines() []psLine {
	out, err := exec.Command("ps", "-A", "-o", "pid=,ppid=").Output()
	if err != nil {
		return nil
	}
	var lines []psLine
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		p, _ := strconv.Atoi(f[0])
		pp, _ := strconv.Atoi(f[1])
		lines = append(lines, psLine{p, pp})
	}
	return lines
}

// pressure is macOS's memory pressure level: 1 normal, 2 warning, 4
// critical. Elsewhere it is 0.
func pressure() int64 {
	if runtime.GOOS != "darwin" {
		return 0
	}
	out, err := exec.Command("sysctl", "-n", "kern.memorystatus_vm_pressure_level").Output()
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return n
}

var pprofHTTP struct {
	once sync.Once
	c    *http.Client
}

// pprofGet fetches path from the pprof socket, reusing one connection, so
// that sampling holds no goroutines or descriptors of its own open in the
// server beyond that one.
func pprofGet(sock, path string) ([]byte, error) {
	pprofHTTP.once.Do(func() {
		pprofHTTP.c = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 1, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", sock)
		}}}
	})
	c := pprofHTTP.c
	resp, err := c.Get("http://pprof" + path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %s", path, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func goroutines(sock string) int64 {
	b, err := pprofGet(sock, "/debug/pprof/goroutine?debug=1")
	if err != nil {
		return -1
	}
	line, _, _ := strings.Cut(string(b), "\n")
	n, _ := strconv.ParseInt(strings.TrimPrefix(line, "goroutine profile: total "), 10, 64)
	return n
}

// heapStats reads the runtime.MemStats lines at the end of the heap
// profile, after a forced collection, so HeapAlloc is the live heap.
func heapStats(sock string) map[string]int64 {
	m := map[string]int64{}
	b, err := pprofGet(sock, "/debug/pprof/heap?debug=1&gc=1")
	if err != nil {
		return m
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimPrefix(sc.Text(), "# "), " = ")
		if !ok || strings.ContainsAny(k, " []") {
			continue
		}
		// Stack reads "in use / from the OS".
		v, _, _ = strings.Cut(v, " / ")
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			m[k] = n
		}
	}
	return m
}
