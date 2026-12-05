package server

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// feedTerminal is a terminal with one data feed and nothing else, enough
// for the feed's flow control.
func feedTerminal() (*terminal, *DataFeed) {
	t := &terminal{}
	f := &DataFeed{t: t, gone: make(chan struct{})}
	t.data.feeds = map[*DataFeed]bool{f: true}
	return t, f
}

func (t *terminal) print(p []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for len(p) > 0 {
		n := min(len(p), 16384)
		t.appendOutput(p[:n])
		p = p[n:]
	}
}

func (t *terminal) behind() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dataBehind()
}

// take reads n bytes from the feed.
func take(tb testing.TB, f *DataFeed, n int) []byte {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var got []byte
	for len(got) < n {
		b, err := f.Next(ctx)
		if err != nil {
			tb.Fatalf("after %d of %d bytes: %v", len(got), n, err)
		}
		got = append(got, b...)
	}
	return got
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

// Rex never cuts off a connected stream for reading slowly: the 1 MiB ring
// used to end one with 1013 as soon as it fell that far behind, and its
// next RESUME was refused. The terminal stops reading the program once the
// stream is 6 MiB behind and reads again once it is down to 5 MiB.
func TestSlowStreamKeepsEveryByteAndPausesTheProgram(t *testing.T) {
	term, f := feedTerminal()
	out := pattern(6 << 20)
	term.print(out)
	if term.behind() {
		t.Fatal("paused at exactly 6 MiB behind")
	}
	term.print([]byte{'x'})
	if !term.behind() {
		t.Fatal("not paused past 6 MiB behind")
	}
	got := take(t, f, 1<<20)
	if !term.behind() {
		t.Fatal("resumed above 5 MiB behind")
	}
	got = append(got, take(t, f, 1)...)
	if term.behind() {
		t.Fatal("still paused at 5 MiB behind")
	}
	got = append(got, take(t, f, len(out)+1-len(got))...)
	if !bytes.Equal(got, append(out, 'x')) {
		t.Fatal("the stream lost or reordered bytes it fell behind on")
	}
	select {
	case <-f.Gone():
		t.Fatal("slow stream ended")
	default:
	}
}

// A stream whose connection is away keeps 1 MiB, as Rex's does; past that it
// ends, and its RESUME is refused.
func TestAwayStreamKeepsOneMiB(t *testing.T) {
	term, f := feedTerminal()
	if !f.Away(0) {
		t.Fatal("an idle stream ended when its connection went away")
	}
	term.print(pattern(1 << 20))
	if !f.Back() {
		t.Fatal("1 MiB of output while away ended the stream")
	}
	take(t, f, 1<<20)
	if !f.Away(10) {
		t.Fatal("an idle stream ended when its connection went away")
	}
	term.print(pattern(1<<20 - 10))
	term.print([]byte{'x'})
	select {
	case <-f.Gone():
	default:
		t.Fatal("more than 1 MiB waiting for an away stream did not end it")
	}
	if f.Back() {
		t.Fatal("an ended stream came back")
	}
}
