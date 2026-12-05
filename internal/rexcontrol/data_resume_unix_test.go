//go:build darwin || linux || freebsd

package rexcontrol

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/lockwo/openrex/internal/server"
)

// Rex refuses a RESUME for a stream that has ended with 0x03, the stream
// isn't available, for a minute after it ended: also a second RESUME after
// one it refused, one for a stream that more than 1 MiB of output piled up
// for while it was away, and one whose client left the server. OpenRex
// answered the first with 0x01, and accepted the second only to end the
// stream with 1013 right after. A block detached from its window while its
// stream was away still resumes on both.
func TestDataResumeRefusalsMatchRex(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "rex-resume-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s")
	ln, err := ListenLocal(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := server.New()
	defer s.Close()
	srv := http.Server{Handler: New(ctx, s, ln)}
	go srv.Serve(ln)
	defer srv.Close()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", path)
	}}
	defer tr.CloseIdleConnections()
	dial := func(route, proto string) *websocket.Conn {
		c, _, err := websocket.Dial(ctx, "ws://rex/api/"+route, &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{proto}})
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadLimit(1 << 20)
		t.Cleanup(func() { c.CloseNow() })
		return c
	}
	client := func() (func(string, obj) obj, *websocket.Conn) {
		c := dial("control", protocol)
		if err := wsjson.Write(ctx, c, obj{"type": "hello", "api_revision": 31}); err != nil {
			t.Fatal(err)
		}
		var welcome obj
		if err := wsjson.Read(ctx, c, &welcome); err != nil {
			t.Fatal(err)
		}
		return func(method string, p obj) obj {
			if err := wsjson.Write(ctx, c, obj{"type": "request", "id": "1", "method": method, "payload": p}); err != nil {
				t.Fatal(err)
			}
			for {
				var m struct {
					Type    string
					Error   wireError
					Payload obj
				}
				if err := wsjson.Read(ctx, c, &m); err != nil {
					t.Fatal(err)
				}
				if m.Type == "response" {
					if m.Error.Code != "" {
						t.Fatalf("%s: %s", method, m.Error.Code)
					}
					return m.Payload
				}
			}
		}, c
	}
	call, _ := client()
	// The program prints 1,200,000 bytes once it reads a line.
	program := `read x; head -c 1200000 /dev/zero | tr '\000' x; echo; echo END; exec sleep 100`
	v := call("session.create", obj{"initial_windows": []any{obj{"layout": obj{"block": obj{"flavor": "com.superlogical.terminal.shell", "options": obj{"shell": "none", "login": false, "command": []string{"/bin/sh", "-c", program}}}}}}})
	sid := v["session_id"].(string)
	bid := v["initial_windows"].([]any)[0].(obj)["block_ids"].([]any)[0].(string)
	call("session.attach", obj{"session_id": sid})
	target := obj{"session_id": sid, "block_id": bid, "data_ref_id": "terminal", "subprotocol": terminalProtocol}
	frame := func(d *websocket.Conn) []byte {
		_, b, err := d.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// open sends a HELLO and reads up to the end of the initial resize.
	open := func(call func(string, obj) obj) (*websocket.Conn, []byte, []byte) {
		ticket, err := base64.RawURLEncoding.DecodeString(call("data.connect", target)["ticket"].(string))
		if err != nil {
			t.Fatal(err)
		}
		d := dial("data", terminalProtocol)
		if err := d.Write(ctx, websocket.MessageBinary, append([]byte{1}, ticket...)); err != nil {
			t.Fatal(err)
		}
		w := frame(d)
		if len(w) != 32 || w[0] != 0x81 {
			t.Fatalf("no welcome: %x", w)
		}
		var got []byte
		for !bytes.HasSuffix(got, []byte("\x1b\\")) {
			got = append(got, frame(d)...)
		}
		return d, w[1:17], got
	}
	resume := func(token []byte, n int) []byte {
		d := dial("data", terminalProtocol)
		msg := binary.LittleEndian.AppendUint64(append([]byte{2}, token...), uint64(n))
		if err := d.Write(ctx, websocket.MessageBinary, msg); err != nil {
			t.Fatal(err)
		}
		return frame(d)
	}

	d, token, got := open(call)
	d.CloseNow()
	if r := resume(token, len(got)-1); !bytes.Equal(r, []byte{0x82, 3}) {
		t.Fatalf("a RESUME that counts too few got %x, not a 0x03 REJECT", r)
	}
	if r := resume(token, len(got)); !bytes.Equal(r, []byte{0x82, 3}) {
		t.Fatalf("a RESUME after a refused one got %x, not a 0x03 REJECT", r)
	}

	// Another client watches the whole output go by.
	other, otherConn := client()
	other("session.attach", obj{"session_id": sid})
	d2, token2, seen := open(other)
	d, token, got = open(call)
	d.CloseNow()
	call("com.superlogical.terminal.write", obj{"session_id": sid, "block_id": bid, "args": obj{"data": "go\n"}})
	for !bytes.Contains(seen, []byte("END")) {
		seen = append(seen, frame(d2)...)
	}
	if r := resume(token, len(got)); !bytes.Equal(r, []byte{0x82, 3}) {
		t.Fatalf("a RESUME after more than 1 MiB of output got %x, not a 0x03 REJECT", r)
	}

	// The other client leaves while its stream is away.
	d2.CloseNow()
	otherConn.Close(websocket.StatusNormalClosure, "")
	for len(call("session.list_clients", obj{"session_id": sid})["clients"].([]any)) > 1 {
	}
	if r := resume(token2, len(seen)); !bytes.Equal(r, []byte{0x82, 3}) {
		t.Fatalf("a RESUME after its client left got %x, not a 0x03 REJECT", r)
	}

	// The block leaves its window while the stream is away.
	d, token, got = open(call)
	d.CloseNow()
	call("session.detach_block", obj{"session_id": sid, "block_id": bid})
	if r := resume(token, len(got)); len(r) != 32 || r[0] != 0x81 {
		t.Fatalf("a RESUME after its block was detached got %x, not a WELCOME", r)
	}
}
