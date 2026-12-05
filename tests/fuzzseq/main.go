// Command fuzzseq is a stateful differential fuzzer. It starts the
// reference Rex server and OpenRex side by side, each isolated in a
// temporary directory, applies the same random sequence of steps to both
// through the stock Rex CLI and the control API (sessions, windows, splits,
// floating layers, detaching, moving, swapping, zooming and focusing
// blocks, renames, input, captures, closes and undo, waits, event streams,
// status and list calls), and after every step compares what each server
// answered, the events it sent and a full snapshot of its state, all
// normalized as tests/audit does. On a difference it shrinks the sequence
// to a minimal one by delta debugging, checks whether it reproduces and
// whether Rex differs from itself on it, and writes it to
// OUT/repro-SEED.txt.
//
// Usage:
//
//	go run ./tests/fuzzseq -rex REX -openrex OPENREX -seed N -steps K
//	go run ./tests/fuzzseq -rex REX -openrex OPENREX -seeds 1-200 -steps 60 -jobs 2
//	go run ./tests/fuzzseq -rex REX -openrex REX ...   (calibrate: Rex against itself)
//	go run ./tests/fuzzseq -rex REX -openrex OPENREX -replay OUT/repro-N.txt
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type config struct {
	rex, openrex string
	steps        int
	work, out    string
	env          []string
	user, host   string
	verbose      bool
	shrinkLimit  time.Duration
}

func main() {
	var cfg config
	flag.StringVar(&cfg.rex, "rex", "", "the reference Rex binary (its CLI drives both servers)")
	flag.StringVar(&cfg.openrex, "openrex", "", "the OpenRex binary; pass the Rex binary again to run Rex against itself")
	seed := flag.Uint64("seed", 1, "the seed of a single run")
	seeds := flag.String("seeds", "", "a range of seeds, FIRST-LAST, instead of -seed")
	flag.IntVar(&cfg.steps, "steps", 60, "steps per sequence")
	jobs := flag.Int("jobs", 1, "server pairs to run at once")
	flag.StringVar(&cfg.out, "out", "/tmp/fuzzseq", "directory for reproductions")
	isolate := flag.String("isolate", "tests/isolate-shell.sh", "the compare scripts' shell isolation, sourced to keep terminals' shells inside the test")
	replay := flag.String("replay", "", "run the steps of a reproduction file once and print both servers' records")
	noShrink := flag.Bool("no-shrink", false, "report differences without shrinking them")
	flag.DurationVar(&cfg.shrinkLimit, "shrink-time", 15*time.Minute, "give up shrinking one difference after this long")
	flag.BoolVar(&cfg.verbose, "v", false, "print every step's records")
	flag.Parse()
	if cfg.rex == "" || cfg.openrex == "" {
		fmt.Fprintln(os.Stderr, "fuzzseq: -rex and -openrex are required")
		os.Exit(2)
	}
	for _, p := range []*string{&cfg.rex, &cfg.openrex, isolate} {
		a, err := filepath.Abs(*p)
		if err != nil {
			fail(err)
		}
		*p = a
	}
	if err := os.MkdirAll(cfg.out, 0700); err != nil {
		fail(err)
	}
	work, err := os.MkdirTemp("", "fuzzseq.")
	if err != nil {
		fail(err)
	}
	cfg.work = work
	cleanup := func() { killAll(); _ = os.RemoveAll(work) }
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		<-c
		cleanup()
		os.Exit(130)
	}()
	if cfg.env, err = isolatedEnv(*isolate, filepath.Join(work, "iso")); err != nil {
		cleanup()
		fail(err)
	}
	cfg.host, _ = os.Hostname()
	if u, err := user.Current(); err == nil {
		cfg.user = u.Username
	}
	code := 0
	if *replay != "" {
		code = replayFile(&cfg, *replay)
	} else {
		first, last := *seed, *seed
		if *seeds != "" {
			a, b, ok := strings.Cut(*seeds, "-")
			x, e1 := strconv.ParseUint(a, 10, 64)
			y, e2 := strconv.ParseUint(b, 10, 64)
			if !ok || e1 != nil || e2 != nil || y < x {
				cleanup()
				fail(fmt.Errorf("-seeds wants FIRST-LAST"))
			}
			first, last = x, y
		}
		code = fuzz(&cfg, first, last, *jobs, !*noShrink)
	}
	cleanup()
	os.Exit(code)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "fuzzseq:", err)
	os.Exit(1)
}

// isolatedEnv sources the compare scripts' isolate-shell.sh in dir and
// returns this process's environment with what it sets, ZDOTDIR and PATH,
// and without anything that would point the CLI or a terminal at another
// server or the account's own files.
func isolatedEnv(script, dir string) ([]string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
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
		if k == "HOME" || k == "SHELL" || k == "ZDOTDIR" || strings.HasPrefix(k, "XDG_") || strings.HasPrefix(k, "REX_") || strings.HasPrefix(k, "OPENREX_") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

// result is one run of a sequence on a pair of servers.
type result struct {
	failStep int // the first step whose records differ, or -1
	diff     string
	records  [2][]string // each side's normalized record of each step
	resolved []string    // the commands each step ran, as the reference side normalized them
	harness  error
}

var pairCounter struct {
	sync.Mutex
	n int
}

// runSeq runs seq on a fresh pair of servers: the reference, and OpenRex
// (or the reference again when calibrating).
func runSeq(cfg *config, seq []op) (r result) {
	r.failStep = -1
	pairCounter.Lock()
	pairCounter.n++
	root := filepath.Join(cfg.work, fmt.Sprintf("pair%d", pairCounter.n))
	pairCounter.Unlock()
	defer os.RemoveAll(root)
	sides := [2]*side{
		newSide("reference", cfg.rex, cfg.rex, filepath.Join(root, "ref"), false, cfg.env, cfg.user, cfg.host),
		newSide("openrex", cfg.openrex, cfg.rex, filepath.Join(root, "ore"), cfg.openrex != cfg.rex, cfg.env, cfg.user, cfg.host),
	}
	defer func() {
		var wg sync.WaitGroup
		for _, s := range sides {
			wg.Add(1)
			go func() { defer wg.Done(); s.stop() }()
		}
		wg.Wait()
	}()
	var errs [2]error
	both(func(i int) { errs[i] = sides[i].start() })
	for _, e := range errs {
		if e != nil {
			r.harness = e
			return r
		}
	}
	// Every sequence starts from the same small fixture.
	var fix [2]string
	both(func(i int) { fix[i], _ = runStep(sides[i], op{kind: "fixture", args: []int{0}}) })
	if cfg.verbose {
		fmt.Printf("=== fixture\n%s", fix[0])
	}
	if fix[0] != fix[1] {
		r.harness = fmt.Errorf("the fixture differs:\n%s", lineDiff(fix[0], fix[1]))
		return r
	}
	for step, o := range seq {
		var recs [2]string
		var cmds [2][]string
		both(func(i int) { recs[i], cmds[i] = runStep(sides[i], o) })
		r.records[0] = append(r.records[0], recs[0])
		r.records[1] = append(r.records[1], recs[1])
		r.resolved = append(r.resolved, strings.Join(cmds[0], "\n"))
		if cfg.verbose {
			fmt.Printf("=== step %d: %s\n%s", step+1, o, recs[0])
		}
		if recs[0] != recs[1] {
			r.failStep = step
			r.diff = lineDiff(recs[0], recs[1])
			return r
		}
	}
	return r
}

func both(f func(i int)) {
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); f(i) }()
	}
	wg.Wait()
}

// runStep runs one step on a side, waits for the server to settle, takes a
// snapshot, and returns the step's normalized record: the commands, what
// they printed or answered, the events both connections received, and the
// state.
func runStep(s *side, o op) (string, []string) {
	pieces, cmds := runOp(s, o)
	s.settle(200 * time.Millisecond)
	// The actor watches the same sessions as the observer: count its events
	// for settling, record the observer's.
	s.actor.drain()
	events := s.observer.drain()
	snap := s.snapshot()
	// The snapshot's own CLI connections send events too: let them pass.
	s.settle(80 * time.Millisecond)
	s.actor.drain()
	s.observer.drain()
	var sb strings.Builder
	var normCmds []string
	for _, c := range cmds {
		t := s.text(c)
		normCmds = append(normCmds, t)
		sb.WriteString("$ " + t + "\n")
	}
	for _, p := range pieces {
		sb.WriteString(p.name + ": " + s.text(p.text) + "\n")
	}
	var evs []string
	for _, e := range events {
		evs = append(evs, "event: "+string(s.norm.Raw(e)))
	}
	for _, e := range unorderedRuns(evs) {
		sb.WriteString(e + "\n")
	}
	for _, sec := range snap {
		sb.WriteString(sec.name + ": " + s.text(sec.body) + "\n")
	}
	return sb.String(), normCmds
}

// lineDiff shows the lines two records don't share, with a line of context.
func lineDiff(a, b string) string {
	x, y := strings.Split(a, "\n"), strings.Split(b, "\n")
	// Longest common subsequence, small inputs.
	n, m := len(x), len(y)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var sb strings.Builder
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && x[i] == y[j]:
			sb.WriteString("  " + x[i] + "\n")
			i++
			j++
		case j < m && (i == n || lcs[i][j+1] >= lcs[i+1][j]):
			sb.WriteString("+ " + y[j] + "\n")
			j++
		default:
			sb.WriteString("- " + x[i] + "\n")
			i++
		}
	}
	return sb.String()
}

// verdict classifies a minimal reproduction.
func verdict(cfg *config, seq []op) string {
	ore := 0
	for range 2 {
		if r := runSeq(cfg, seq); r.failStep >= 0 {
			ore++
		}
	}
	if cfg.openrex == cfg.rex {
		return fmt.Sprintf("rex-nondeterminism (reproduced %d/2)", ore)
	}
	self := *cfg
	self.openrex = cfg.rex
	rex := 0
	for range 3 {
		if r := runSeq(&self, seq); r.failStep >= 0 {
			rex++
		}
	}
	switch {
	case rex > 0:
		return fmt.Sprintf("rex-nondeterminism (Rex differed from itself %d/3, OpenRex %d/2)", rex, ore)
	case ore == 2:
		return "openrex-difference (reproduced 2/2, Rex agrees with itself 3/3)"
	default:
		return fmt.Sprintf("flaky (reproduced %d/2, Rex agrees with itself 3/3)", ore)
	}
}

func fuzz(cfg *config, first, last uint64, jobs int, shrink bool) int {
	type outcome struct {
		seed    uint64
		line    string
		explain string
	}
	seedCh := make(chan uint64)
	outCh := make(chan outcome)
	var wg sync.WaitGroup
	for range max(jobs, 1) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for seed := range seedCh {
				start := time.Now()
				seq := generate(seed, cfg.steps)
				r := runSeq(cfg, seq)
				if r.harness != nil {
					outCh <- outcome{seed, fmt.Sprintf("seed %d: harness error: %v", seed, r.harness), "harness"}
					continue
				}
				if r.failStep < 0 {
					outCh <- outcome{seed, fmt.Sprintf("seed %d: same (%d steps, %s)", seed, len(seq), time.Since(start).Round(time.Second)), ""}
					continue
				}
				if cfg.verbose {
					fmt.Printf("seed %d: step %d differs:\n%s", seed, r.failStep+1, r.diff)
				}
				min := seq[:r.failStep+1]
				minR := r
				if shrink {
					min, minR = shrinkSeq(cfg, min, seq[r.failStep].kind)
				}
				if minR.failStep < 0 {
					// The difference did not come back: record the one seen.
					minR = r
				}
				class := verdict(cfg, min)
				path := filepath.Join(cfg.out, fmt.Sprintf("repro-%d.txt", seed))
				writeRepro(cfg, path, seed, len(seq), r.failStep, min, minR, class)
				outCh <- outcome{seed, fmt.Sprintf("seed %d: step %d (%s) differs; %d-step reproduction in %s: %s", seed, r.failStep+1, seq[r.failStep].kind, len(min), path, class), class}
			}
		}()
	}
	go func() {
		for s := first; s <= last; s++ {
			seedCh <- s
		}
		close(seedCh)
		wg.Wait()
		close(outCh)
	}()
	counts := map[string]int{}
	for o := range outCh {
		fmt.Println(o.line)
		if o.explain != "" {
			counts[strings.SplitN(o.explain, " ", 2)[0]]++
		}
	}
	fmt.Printf("fuzzseq: seeds %d-%d, %d steps each: %d openrex differences, %d flaky, %d Rex nondeterminism, %d harness errors\n",
		first, last, cfg.steps, counts["openrex-difference"], counts["flaky"], counts["rex-nondeterminism"], counts["harness"])
	if counts["openrex-difference"]+counts["flaky"]+counts["harness"] > 0 || (cfg.openrex == cfg.rex && counts["rex-nondeterminism"] > 0) {
		return 1
	}
	return 0
}

// shrinkSeq reduces seq by delta debugging to a minimal sequence that still
// ends in a difference at a step of the same kind.
func shrinkSeq(cfg *config, seq []op, kind string) ([]op, result) {
	deadline := time.Now().Add(cfg.shrinkLimit)
	var last result
	test := func(c []op) bool {
		if len(c) == 0 || time.Now().After(deadline) {
			return false
		}
		r := runSeq(cfg, c)
		if r.failStep >= 0 && c[r.failStep].kind == kind {
			last = r
			return true
		}
		return false
	}
	trim := func(c []op) []op { return c[:last.failStep+1] }
	if !test(seq) {
		// It didn't reproduce; keep the original.
		return seq, runSeq(cfg, seq)
	}
	seq = trim(seq)
	best := last
	n := 2
	for len(seq) >= 2 {
		chunk := (len(seq) + n - 1) / n
		reduced := false
		for start := 0; start < len(seq); start += chunk {
			end := min(start+chunk, len(seq))
			cand := append(append([]op{}, seq[:start]...), seq[end:]...)
			if test(cand) {
				seq, best = trim(cand), last
				n = max(n-1, 2)
				reduced = true
				break
			}
		}
		if !reduced {
			if n >= len(seq) {
				break
			}
			n = min(2*n, len(seq))
		}
		if time.Now().After(deadline) {
			break
		}
	}
	// A step's numbers can often be smaller, too: try each step's sub-step
	// removed, which leaves an events step listening to nothing.
	for i := range seq {
		if seq[i].sub != nil {
			cand := append([]op{}, seq...)
			cand[i] = op{kind: seq[i].kind, args: seq[i].args}
			if test(cand) {
				seq, best = trim(cand), last
			}
		}
	}
	return seq, best
}

func writeRepro(cfg *config, path string, seed uint64, steps, failStep int, seq []op, r result, class string) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# fuzzseq reproduction: seed %d (%d steps) first differed at step %d\n", seed, steps, failStep+1)
	fmt.Fprintf(&sb, "# verdict: %s\n", class)
	fmt.Fprintf(&sb, "# rerun: go run ./tests/fuzzseq -rex %s -openrex %s -replay %s\n", cfg.rex, cfg.openrex, path)
	for _, o := range seq {
		fmt.Fprintf(&sb, "op %s\n", o)
	}
	sb.WriteString("#\n# what each step ran (reference side):\n")
	for i, c := range r.resolved {
		for _, l := range strings.Split(c, "\n") {
			fmt.Fprintf(&sb, "# %d: %s\n", i+1, l)
		}
	}
	if r.failStep >= 0 {
		fmt.Fprintf(&sb, "#\n# step %d, reference (-) against %s (+):\n", r.failStep+1, map[bool]string{true: "Rex again", false: "OpenRex"}[cfg.openrex == cfg.rex])
		for _, l := range strings.Split(strings.TrimRight(r.diff, "\n"), "\n") {
			sb.WriteString("# " + l + "\n")
		}
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0600); err != nil {
		fmt.Fprintln(os.Stderr, "fuzzseq:", err)
	}
}

func readRepro(path string) ([]op, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var seq []op
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "op ")
		if !ok {
			continue
		}
		o, err := parseOp(line)
		if err != nil {
			return nil, err
		}
		seq = append(seq, o)
	}
	return seq, sc.Err()
}

func replayFile(cfg *config, path string) int {
	seq, err := readRepro(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fuzzseq:", err)
		return 1
	}
	r := runSeq(cfg, seq)
	if r.harness != nil {
		fmt.Fprintln(os.Stderr, "fuzzseq:", r.harness)
		return 1
	}
	for i := range r.records[0] {
		fmt.Printf("=== step %d: %s\n", i+1, seq[i])
		if r.records[0][i] == r.records[1][i] {
			fmt.Print(r.records[0][i])
		} else {
			fmt.Print(lineDiff(r.records[0][i], r.records[1][i]))
		}
	}
	if r.failStep >= 0 {
		fmt.Printf("fuzzseq: step %d differs\n", r.failStep+1)
		return 1
	}
	fmt.Printf("fuzzseq: %d steps, no differences\n", len(seq))
	return 0
}
