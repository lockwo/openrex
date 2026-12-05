package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsConsolePipe(t *testing.T) {
	const bound = 5 * time.Second
	t.Run("input", func(t *testing.T) {
		writer, peer, err := consolePipe(false)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		// CreatePseudoConsole duplicates this synchronous input handle.
		// Drop our original as newPTY does, then read from its duplicate.
		var input windows.Handle
		self := windows.CurrentProcess()
		err = windows.DuplicateHandle(self, peer, self, &input, 0, true, windows.DUPLICATE_SAME_ACCESS)
		_ = windows.CloseHandle(peer)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(input)
		if err := writer.SetWriteDeadline(time.Now().Add(bound)); err != nil {
			t.Fatal(err)
		}
		const want = "echo openrex-ok\r\n"
		if n, err := writer.Write([]byte(want)); err != nil || n != len(want) {
			t.Fatalf("write = (%d, %v), want (%d, nil)", n, err, len(want))
		}
		var got [len(want)]byte
		var n uint32
		if err := windows.ReadFile(input, got[:], &n, nil); err != nil || string(got[:n]) != want {
			t.Fatalf("ConPTY input = (%q, %v), want (%q, nil)", got[:n], err, want)
		}
	})
	t.Run("output", func(t *testing.T) {
		reader, peer, err := consolePipe(true)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(peer)
		closed := false
		defer func() {
			if !closed {
				go reader.Close()
			}
		}()
		if err := reader.SetReadDeadline(time.Now().Add(bound)); err != nil {
			t.Fatal(err)
		}
		const want = "output"
		var n uint32
		if err := windows.WriteFile(peer, []byte(want), &n, nil); err != nil || n != uint32(len(want)) {
			t.Fatalf("ConPTY output write = (%d, %v), want (%d, nil)", n, err, len(want))
		}
		var got [len(want)]byte
		if _, err := io.ReadFull(reader, got[:]); err != nil || string(got[:]) != want {
			t.Fatalf("read = (%q, %v), want (%q, nil)", got, err, want)
		}
		if err := reader.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}

		// Keep the peer open and idle. Only closing the host can release this read.
		started := make(chan struct{})
		readDone := make(chan error, 1)
		go func() {
			close(started)
			var b [1]byte
			_, err := reader.Read(b[:])
			readDone <- err
		}()
		<-started
		select {
		case err := <-readDone:
			t.Fatalf("read completed with no data and an open peer: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		closeDone := make(chan error, 1)
		go func() { closeDone <- reader.Close() }()
		closed = true
		expired := time.After(bound)
		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatal(err)
			}
		case <-expired:
			t.Fatal("closing the output pipe hung with a pending read")
		}
		select {
		case err := <-readDone:
			if !errors.Is(err, os.ErrClosed) {
				t.Fatalf("pending read returned %v, want closed-pipe error", err)
			}
		case <-expired:
			t.Fatal("closing the output pipe did not cancel its pending read")
		}
	})
}

func TestWindowsConPTYInput(t *testing.T) {
	const helper = "OPENREX_TEST_CONPTY_REDIRECTED"
	if os.Getenv(helper) != "1" {
		// Redirect the server's standard handles regardless of how go test
		// was invoked. Leave stdin open but idle so reading it cannot work.
		stdin, idle, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()
		defer idle.Close()
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "-test.run=^"+t.Name()+"$")
		cmd.WaitDelay = time.Second
		cmd.Stdin = stdin
		cmd.Env = append(os.Environ(), helper+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ConPTY with redirected standard handles: %v\n%s", err, output)
		}
		return
	}

	dir := t.TempDir()
	dev, reader, writer, err := newPTY(80, 24)
	if err != nil {
		t.Fatal(err)
	}
	child, err := startPTY(dev, "cmd.exe", []string{"cmd.exe", "/q", "/d", "/k"}, dir, append(os.Environ(), "PROMPT=$G"))
	if err != nil {
		closeDevice(dev, reader)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		killAttached(dev, child)
		_ = windows.CloseHandle(dev.child)
		if _, err := child.Wait(); err != nil {
			t.Error(err)
		}
	})

	deadline := time.Now().Add(10 * time.Second)
	if err := reader.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := writer.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var output []byte
	readUntil := func(want string) {
		var buf [1024]byte
		for {
			n, err := reader.Read(buf[:])
			output = append(output, buf[:n]...)
			if bytes.Contains(output, []byte(want)) {
				return
			}
			if err != nil {
				t.Fatalf("waiting for %q: %v, output %q", want, err, output)
			}
		}
	}
	readUntil(">")
	// Escape one character so rendering the input alone cannot pass the test.
	const command = "echo openrex-o^k\r\n"
	if n, err := writer.Write([]byte(command)); err != nil || n != len(command) {
		t.Fatalf("writing to ConPTY: sent %d of %d bytes: %v", n, len(command), err)
	}
	readUntil("openrex-ok")
}
