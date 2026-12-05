//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// cliWorker is a person, or an agent, at a shell running the CLI: listing,
// creating a session with a shell, typing into it, pressing keys,
// capturing, running commands in new windows and splits, and killing the
// session to start over once it holds six blocks.
func cliWorker(h *harness, rng *rand.Rand) {
	ctx := h.ctx
	var shell string // the session's shell block
	var blocks int
	type creation struct {
		BlockIDs []string `json:"block_ids"`
	}
	for sleep(ctx, between(rng, time.Second, 3*time.Second)) {
		if shell == "" || blocks >= 6 {
			if shell != "" {
				h.cliStep("cli", "kill", "kill", "soak-cli")
			}
			out, err := h.cliOutput(ctx, "new", "soak-cli", "--json")
			if !h.check("cli", "new", err) {
				shell = ""
				continue
			}
			c, err := decode[created](out)
			if !h.check("cli", "new", err) {
				continue
			}
			shell, blocks = c.firstBlock(), 1
			continue
		}
		switch rng.IntN(10) {
		case 0:
			h.cliStep("cli", "ls", "ls")
		case 1:
			h.cliStep("cli", "send", "send", "-b", shell, "--enter", fmt.Sprintf("echo cli %d; ls", rng.IntN(1e6)))
		case 2:
			h.cliStep("cli", "send_key", "send-key", "-b", shell, pick(rng, []string{"enter", "ctrl+c", "up", "ctrl+l", "tab"}))
		case 3:
			h.cliStep("cli", "capture", "capture", "-b", shell, pick(rng, []string{"--format=text", "--format=html", "--format=vt", "--trim"}))
		case 4, 5:
			args := []string{"run", "-s", "soak-cli", "--focus=false", "--json", "--", "sh", "-c", fmt.Sprintf("seq 1 %d; sleep %d", sizeBetween(rng, 100, 20000), rng.IntN(20))}
			if chance(rng, 0.3) {
				args = append(args[:4], append([]string{"--keep-open"}, args[4:]...)...)
				blocks++
			}
			h.cliStep("cli", "run", args...)
		case 6:
			out, err := h.cliOutput(ctx, "split", "-s", "soak-cli", "-b", shell, "--split="+pick(rng, []string{"right", "below"}), "--json")
			if h.check("cli", "split", err) {
				if c, err := decode[creation](out); err == nil {
					blocks += len(c.BlockIDs)
				}
			}
		case 7:
			h.cliStep("cli", "zoom", "zoom", "-b", shell)
		case 8:
			h.cliStep("cli", "status", pick(rng, [][]string{{"server", "status"}, {"window", "ls", "-s", "soak-cli"}, {"block", "ls", "-s", "soak-cli"}, {"client", "ls", "--all"}, {"api", "call", "session.list"}})...)
		case 9:
			h.cliStep("cli", "capture_raw", "capture", "-b", shell, "--raw")
		}
	}
}

func (h *harness) cliStep(worker, step string, args ...string) bool {
	_, err := h.cliOutput(h.ctx, args...)
	return h.check(worker, step, err)
}

var forwardListen = regexp.MustCompile(`INFO\s+forwarding listen=(\S+)`)

// forwardWorker runs openrex forward new with a -L and a -R forward, over
// ports or Unix sockets, sends data through each both ways and checks it
// comes back, then stops the forward with SIGTERM or, a quarter of the
// time, SIGKILL, which leaves its blocks behind for forward close.
func forwardWorker(h *harness, rng *rand.Rand) {
	ctx := h.ctx
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if !h.check("forward", "echo", err) {
		return
	}
	defer echo.Close()
	go serveEcho(echo)
	target := echo.Addr().String()
	c, err := h.connect(ctx, viaSocket, "soak-forward", "")
	if !h.check("forward", "connect", err) {
		return
	}
	defer c.close()
	if !h.check("forward", "session", c.do(ctx, "session.create", object{"label": "soak-fwd"}, nil)) {
		return
	}
	for n := 1; sleep(ctx, between(rng, 5*time.Second, 30*time.Second)); n++ {
		local := "0:" + target
		if chance(rng, 0.3) {
			local = filepath.Join(h.work, fmt.Sprintf("l%d.sock", n%4)) + ":" + target
		}
		remote := "0:" + target
		if chance(rng, 0.3) {
			remote = filepath.Join(h.work, fmt.Sprintf("r%d.sock", n%4)) + ":" + target
		}
		cmd := h.cliCommand(ctx, "forward", "new", "-v", "-s", "soak-fwd", "-L", local, "-R", remote)
		stderr, err := cmd.StderrPipe()
		if !h.check("forward", "start", err) || !h.check("forward", "start", cmd.Start()) {
			continue
		}
		h.procs.add(cmd)
		addrs := make(chan string, 2)
		go func() {
			sc := bufio.NewScanner(stderr)
			for sc.Scan() {
				if m := forwardListen.FindStringSubmatch(sc.Text()); m != nil {
					addrs <- m[1]
				}
			}
			close(addrs)
		}()
		ok := true
		for range 2 {
			var a string
			select {
			case a = <-addrs:
			case <-time.After(15 * time.Second):
			case <-ctx.Done():
			}
			if a == "" {
				if ctx.Err() == nil {
					h.check("forward", "listen", errors.New("openrex forward new reported no listener in 15s"))
				}
				ok = false
				break
			}
			for range 1 + rng.IntN(3) {
				if !h.check("forward", "carry", carry(ctx, a, sizeBetween(rng, 16<<10, 2<<20), rng.Uint64())) {
					ok = false
				}
			}
		}
		if chance(rng, 0.25) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			h.procs.remove(cmd)
			h.cliStep("forward", "close", "forward", "close", "-s", "soak-fwd", "--all")
		} else {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_ = cmd.Wait()
			h.procs.remove(cmd)
		}
		if ok {
			h.stats.op("forward.round")
		}
	}
}

func serveEcho(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}()
	}
}

// carry sends size bytes through the forward listening at addr, to the
// echo server, and checks that the same bytes come back.
func carry(ctx context.Context, addr string, size int, seed uint64) error {
	network := "tcp"
	if strings.Contains(addr, "/") {
		network = "unix"
	}
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	data := make([]byte, size)
	r := rand.New(rand.NewPCG(seed, 0))
	for i := range data {
		data[i] = byte(r.Uint32())
	}
	var werr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, werr = conn.Write(data)
	}()
	got := make([]byte, size)
	_, rerr := io.ReadFull(conn, got)
	wg.Wait()
	if werr != nil {
		return fmt.Errorf("forward %s: write: %w", addr, werr)
	}
	if rerr != nil {
		return fmt.Errorf("forward %s: read: %w", addr, rerr)
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("forward %s: %d bytes came back changed", addr, size)
	}
	return nil
}

// transferWorker copies files and directories to the server and back with
// openrex cp and checks they arrive intact. One copy in seven is
// interrupted partway.
func transferWorker(h *harness, rng *rand.Rand) {
	ctx := h.ctx
	home := filepath.Join(h.work, "home")
	remote := filepath.Join(home, "soak-xfer")
	up := filepath.Join(h.work, "local", "up")
	down := filepath.Join(h.work, "local", "down")
	for n := 1; sleep(ctx, between(rng, 3*time.Second, 15*time.Second)); n++ {
		for _, d := range []string{remote, up, down} {
			_ = os.RemoveAll(d)
			_ = os.MkdirAll(d, 0o700)
		}
		name := fmt.Sprintf("f%d", n)
		dir := chance(rng, 0.3)
		src := filepath.Join(up, name)
		if dir {
			_ = os.MkdirAll(src, 0o700)
			for i := range 2 + rng.IntN(8) {
				writeRandom(filepath.Join(src, fmt.Sprintf("part%d", i)), sizeBetween(rng, 1<<10, 512<<10), rng.Uint64())
			}
		} else {
			writeRandom(src, sizeBetween(rng, 1<<10, 4<<20), rng.Uint64())
		}
		upArgs := []string{"cp", src, ":soak-xfer/"}
		downArgs := []string{"cp", ":soak-xfer/" + name, down + "/"}
		if dir {
			upArgs = append([]string{"cp", "-r"}, upArgs[1:]...)
			downArgs = append([]string{"cp", "-r"}, downArgs[1:]...)
		}
		if chance(rng, 1.0/7) {
			// Interrupted partway: the server must clean up after it.
			cmd := h.cliCommand(ctx, pick(rng, [][]string{upArgs, downArgs})...)
			if h.check("transfer", "start", cmd.Start()) {
				h.procs.add(cmd)
				sleep(ctx, between(rng, 0, 300*time.Millisecond))
				_ = cmd.Process.Signal(pick(rng, []os.Signal{syscall.SIGTERM, syscall.SIGKILL}))
				_ = cmd.Wait()
				h.procs.remove(cmd)
				h.stats.op("transfer.interrupted")
			}
			continue
		}
		if !h.cliStep("transfer", "upload", upArgs...) || !h.cliStep("transfer", "download", downArgs...) {
			continue
		}
		h.check("transfer", "compare", sameTree(src, filepath.Join(down, name)))
	}
}

func writeRandom(path string, size int, seed uint64) {
	b := make([]byte, size)
	r := rand.New(rand.NewPCG(seed, 1))
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	_ = os.WriteFile(path, b, 0o600)
}

// sameTree checks that b holds the same files as a, with the same bytes.
func sameTree(a, b string) error {
	return filepath.WalkDir(a, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(a, p)
		want, _ := os.ReadFile(p)
		got, err := os.ReadFile(filepath.Join(b, rel))
		if err != nil {
			return fmt.Errorf("copy of %s: %w", rel, err)
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("copy of %s came back changed", rel)
		}
		return nil
	})
}
