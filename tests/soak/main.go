//go:build unix

// Command soak runs one OpenRex server for hours under a bounded, realistic
// mix of work and samples its resource use, to find the memory, goroutine,
// file descriptor and latency leaks that tests too short to reach a steady
// state never show.
//
// The work: sessions, windows, splits and floating layers created, closed,
// undone and destroyed; terminals printing steady and bursty output, among
// it large bursts, binary noise, styled text with titles and links, and
// scrollback grown towards its cap; send, send-key, capture and the other
// CLI commands; app and HTTP clients attaching, streaming blocks' output,
// owning and resizing them, closing, dropping, resuming and abandoning
// their connections; OpenRex's web client's tabs long-polling events and
// output over REST; event subscribers; forwards carrying data both ways;
// copies up and down. The live set stays bounded, so after the warm-up the
// server should hold steady.
//
// Every interval it samples the server's RSS, open file descriptors,
// threads, the processes under it, the sessions, blocks and clients it
// holds, its goroutines and live heap, and the latency of ls, capture and
// send through the API and through the CLI. It writes samples.csv and
// summary.txt to the output directory, with each metric's slope after the
// warm-up, and profiles at the end of the warm-up and of the run to compare
// with go tool pprof -base. After the work stops it destroys everything,
// waits for what the server keeps for a minute (dropped clients, streams
// waiting to resume, undoable closes) to expire, and compares the drained
// server with the one it started.
//
// Goroutines and heap come from net/http/pprof, which only a build with the
// pprof tag serves, on the Unix socket that OPENREX_PPROF_SOCKET names:
//
//	go build -tags pprof -o /tmp/openrex-pprof .
//	go run ./tests/soak -openrex /tmp/openrex-pprof -duration 3h -out /tmp/soak-3h
//
// Each worker draws from its own generator seeded by -seed, so a seed
// repeats each worker's choices. Workers run concurrently, so the order in
// which their steps reach the server, and what each finds there, varies.
//
// It exits 1 when a metric grows after the warm-up, the drained server
// holds more than it started with, the server fails, or a request fails in
// a way concurrent work does not explain.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

type options struct {
	openrex  string
	duration time.Duration
	warmup   time.Duration
	interval time.Duration
	drain    time.Duration
	seed     uint64
	out      string
	isolate  string
	sessions int
	blocks   int
	keep     bool
	pprof    bool
	verbose  bool
	workers  string
}

func main() {
	var o options
	flag.StringVar(&o.openrex, "openrex", "", "the OpenRex binary to soak, built with -tags pprof for goroutines and heap (required)")
	flag.DurationVar(&o.duration, "duration", 30*time.Minute, "how long to run the work")
	flag.DurationVar(&o.warmup, "warmup", 10*time.Minute, "the start of the run left out of the slopes, while the live set fills")
	flag.DurationVar(&o.interval, "interval", 30*time.Second, "time between samples")
	flag.DurationVar(&o.drain, "drain", 75*time.Second, "how long to wait, once everything is destroyed, for what the server keeps for a minute to expire")
	flag.Uint64Var(&o.seed, "seed", 1, "the seed of every worker's choices")
	flag.StringVar(&o.out, "out", "/tmp/openrex-soak", "directory for samples.csv, summary.txt, profiles and logs")
	flag.StringVar(&o.isolate, "isolate", "tests/isolate-shell.sh", "the compare scripts' shell isolation, sourced to keep terminals' shells inside the test")
	flag.IntVar(&o.sessions, "sessions", 4, "most sessions the layout worker keeps")
	flag.IntVar(&o.blocks, "blocks", 12, "most blocks the layout worker keeps across its sessions")
	flag.BoolVar(&o.keep, "keep", false, "keep the server's temporary directory")
	flag.BoolVar(&o.pprof, "pprof", true, "require the server's pprof socket; -pprof=false samples only what ps and lsof see")
	flag.BoolVar(&o.verbose, "v", false, "log every unexpected error as it happens")
	flag.StringVar(&o.workers, "workers", "", "comma-separated workers to run, such as layout,output,app,web for data streams (default all)")
	flag.Parse()
	if o.openrex == "" || flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: go run ./tests/soak -openrex BIN [-duration 3h] [flags]")
		flag.PrintDefaults()
		os.Exit(2)
	}
	for _, name := range strings.Split(o.workers, ",") {
		if name != "" && !slices.ContainsFunc(workers, func(w worker) bool { return w.name == name }) {
			fail(fmt.Errorf("-workers: no worker is named %q", name))
		}
	}
	if o.warmup >= o.duration {
		fail(fmt.Errorf("-warmup %s leaves nothing of -duration %s to measure", o.warmup, o.duration))
	}
	for _, p := range []*string{&o.openrex, &o.isolate, &o.out} {
		a, err := filepath.Abs(*p)
		if err != nil {
			fail(err)
		}
		*p = a
	}
	if err := os.MkdirAll(o.out, 0o700); err != nil {
		fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	os.Exit(run(ctx, &o))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "soak:", err)
	os.Exit(1)
}

// harness is the server under test and what every worker shares.
type harness struct {
	o        *options
	ctx      context.Context // ends when the work should stop
	work     string          // the temporary directory
	env      []string        // the isolated environment of the server and the CLI
	socket   string
	pprof    string // the pprof socket, if the server serves one
	httpAddr string
	token    string
	server   *exec.Cmd
	exited   chan struct{}
	stats    *stats
	procs    procs
	log      *logger
	printing printing // when the output worker's bursts print
}

func run(parent context.Context, o *options) int {
	work, err := os.MkdirTemp("/tmp", "openrex-soak.")
	if err != nil {
		fail(err)
	}
	h := &harness{o: o, work: work, socket: filepath.Join(work, "control.sock"), stats: newStats(), exited: make(chan struct{})}
	h.log = newLogger(filepath.Join(o.out, "errors.log"), o.verbose)
	defer h.log.close()
	cleanup := func() {
		h.procs.killAll()
		if h.server != nil && h.server.Process != nil {
			_ = h.server.Process.Kill()
		}
		if !o.keep {
			_ = os.RemoveAll(work)
		}
	}
	defer cleanup()
	if err := h.start(); err != nil {
		fmt.Fprintln(os.Stderr, "soak:", err)
		return 1
	}
	fmt.Printf("soak: server pid %d, %s, http://%s, work in %s, output in %s\n", h.server.Process.Pid, h.socket, h.httpAddr, work, o.out)
	return h.soak(parent)
}

// isolatedEnv sources isolate-shell.sh in dir and returns this process's
// environment with what it sets, ZDOTDIR and PATH, and without anything
// that would point the CLI or a terminal at another server or the account's
// own files.
func isolatedEnv(script, dir string) ([]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	c := exec.Command("/bin/sh", "-c", `. "$1"; isolate_shell "$2" >&2; printf '%s\n%s\n' "$ZDOTDIR" "$PATH"`, "sh", script, dir)
	c.Env = append(baseEnv(), "HOME="+dir)
	c.Stderr = os.Stderr
	out, err := c.Output()
	if err != nil {
		return nil, fmt.Errorf("isolate_shell: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2 {
		return nil, fmt.Errorf("isolate_shell printed %q", out)
	}
	return append(baseEnv(), "ZDOTDIR="+lines[0], "PATH="+lines[1]), nil
}

func baseEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if k == "HOME" || k == "SHELL" || k == "ZDOTDIR" || strings.HasPrefix(k, "XDG_") || strings.HasPrefix(k, "REX_") || strings.HasPrefix(k, "OPENREX_") || k == "SSH_AUTH_SOCK" || k == "BROWSER" {
			continue
		}
		env = append(env, kv)
	}
	return env
}

var webClientURL = regexp.MustCompile(`OpenRex web client .*url=http://(\S+)`)

// start starts the server in its own directories and waits until it
// listens on both its socket and its HTTP listener.
func (h *harness) start() error {
	env, err := isolatedEnv(h.o.isolate, filepath.Join(h.work, "iso"))
	if err != nil {
		return err
	}
	for _, d := range []string{"home", "config", "state", "run", "data", "cache", "server-state", "local"} {
		if err := os.MkdirAll(filepath.Join(h.work, d), 0o700); err != nil {
			return err
		}
	}
	h.env = append(env, "HOME="+filepath.Join(h.work, "home"), "XDG_CONFIG_HOME="+filepath.Join(h.work, "config"),
		"XDG_STATE_HOME="+filepath.Join(h.work, "state"), "XDG_RUNTIME_DIR="+filepath.Join(h.work, "run"),
		"REX_RUNTIME_DIR="+filepath.Join(h.work, "run"), "XDG_DATA_HOME="+filepath.Join(h.work, "data"),
		"XDG_CACHE_HOME="+filepath.Join(h.work, "cache"), "SHELL=/bin/sh")
	logPath := filepath.Join(h.o.out, "server.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		return err
	}
	defer logFile.Close()
	// At debug level the server logs why it refuses each data handshake,
	// which resumeErr quotes.
	h.server = exec.Command(h.o.openrex, "server", "run", "--listen", "unix://"+h.socket, "--http-listen", "127.0.0.1:0",
		"--log-level", "debug", "--restore=false", "--state-dir", filepath.Join(h.work, "server-state"))
	h.server.Dir = filepath.Join(h.work, "home")
	pprofSock := filepath.Join(h.work, "pprof.sock")
	h.server.Env = append(append([]string{}, h.env...), "OPENREX_PPROF_SOCKET="+pprofSock)
	h.server.Stdout, h.server.Stderr = logFile, logFile
	if err := h.server.Start(); err != nil {
		return err
	}
	go func() {
		_ = h.server.Wait()
		close(h.exited)
	}()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-h.exited:
			return fmt.Errorf("the server exited at start: %s", h.server.ProcessState)
		default:
		}
		if b, _ := os.ReadFile(logPath); h.httpAddr == "" {
			if m := webClientURL.FindSubmatch(b); m != nil {
				h.httpAddr = string(m[1])
			}
		}
		if _, err := os.Stat(h.socket); err == nil && h.httpAddr != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if h.httpAddr == "" {
		return fmt.Errorf("the server did not start listening in 20s; see %s", logPath)
	}
	if _, err := os.Stat(pprofSock); err == nil {
		h.pprof = pprofSock
	} else if h.o.pprof {
		return fmt.Errorf("%s serves no pprof socket: build it with go build -tags pprof, or pass -pprof=false", h.o.openrex)
	}
	tok, err := h.cliOutput(context.Background(), "token")
	if err != nil {
		return fmt.Errorf("openrex token: %w", err)
	}
	h.token = strings.TrimSpace(tok)
	return nil
}

// alive reports whether the server is still running.
func (h *harness) alive() bool {
	select {
	case <-h.exited:
		return false
	default:
		return true
	}
}

// cli runs the CLI against the server, from the local directory, and
// returns its standard output. An exit status other than 0 is an error that
// carries the start of its standard error.
func (h *harness) cliOutput(ctx context.Context, args ...string) (string, error) {
	cmd := h.cliCommand(ctx, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return string(out), &cliError{args: args, err: err, stderr: msg}
	}
	return string(out), nil
}

// cliCommand is the CLI pointed at the server. Commands that need no
// server, such as token, run without -S, which they refuse.
func (h *harness) cliCommand(ctx context.Context, args ...string) *exec.Cmd {
	full := args
	if len(args) == 0 || args[0] != "token" {
		full = append([]string{"--autostart=false", "-S", "unix://" + h.socket}, args...)
	}
	cmd := exec.CommandContext(ctx, h.o.openrex, full...)
	cmd.Dir = filepath.Join(h.work, "local")
	cmd.Env = h.env
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

type cliError struct {
	args   []string
	err    error
	stderr string
}

func (e *cliError) Error() string {
	return fmt.Sprintf("openrex %s: %v: %s", strings.Join(e.args, " "), e.err, e.stderr)
}

// procs tracks the long-running commands the workers start, so that an
// interrupted run stops them.
type procs struct {
	mu   sync.Mutex
	live map[*exec.Cmd]bool
}

func (p *procs) add(c *exec.Cmd) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.live == nil {
		p.live = map[*exec.Cmd]bool{}
	}
	p.live[c] = true
}

func (p *procs) remove(c *exec.Cmd) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.live, c)
}

func (p *procs) killAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for c := range p.live {
		if c.Process != nil {
			_ = c.Process.Kill()
		}
	}
}

// logger writes unexpected errors to errors.log, the first few of each kind
// in full, and counts the rest.
type logger struct {
	mu      sync.Mutex
	f       *os.File
	w       *bufio.Writer
	verbose bool
	seen    map[string]int
}

func newLogger(path string, verbose bool) *logger {
	f, err := os.Create(path)
	if err != nil {
		fail(err)
	}
	return &logger{f: f, w: bufio.NewWriter(f), verbose: verbose, seen: map[string]int{}}
}

func (l *logger) printf(kind, format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen[kind]++
	if l.seen[kind] > 20 {
		return
	}
	line := fmt.Sprintf("%s %s: %s\n", time.Now().Format("15:04:05"), kind, fmt.Sprintf(format, args...))
	_, _ = l.w.WriteString(line)
	_ = l.w.Flush()
	if l.verbose {
		_, _ = io.WriteString(os.Stderr, line)
	}
}

func (l *logger) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = l.w.Flush()
	_ = l.f.Close()
}
