//go:build darwin || linux || freebsd

package rexcontrol

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/lockwo/openrex/internal/server"
)

// Optional: REX_REFERENCE_BINARY points to the unmodified revision-31 CLI.
// It will create the session, resize the PTY, and type input on the isolated
// test socket. It is never allowed to use a default socket or autostart.
func TestTerminalDataInteroperability(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "rex-stream-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s")
	ln, err := ListenLocal(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s := server.New()
	defer s.Close()
	h := New(ctx, s, ln)
	srv := http.Server{Handler: h}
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
		t.Cleanup(func() { c.CloseNow() })
		return c
	}
	c := dial("control", protocol)
	if err := wsjson.Write(ctx, c, obj{"type": "hello", "api_revision": 31}); err != nil {
		t.Fatal(err)
	}
	var welcome obj
	if err := wsjson.Read(ctx, c, &welcome); err != nil {
		t.Fatal(err)
	}
	rpc := func(method string, p obj) (obj, string) {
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
				return m.Payload, m.Error.Code
			}
		}
	}
	call := func(name string, p obj) obj {
		v, code := rpc(name, p)
		if code != "" {
			t.Fatalf("%s: %s", name, code)
		}
		return v
	}
	stock := os.Getenv("REX_REFERENCE_BINARY")
	native := func(args ...string) string {
		cmd := exec.CommandContext(ctx, stock, append([]string{"--autostart=false", "--timeout", "4s", "-S", "unix://" + path}, args...)...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/bin:/usr/bin", "SHELL=/bin/sh", "HOME=" + dir, "TMPDIR=" + dir, "XDG_CONFIG_HOME=" + dir, "XDG_STATE_HOME=" + dir}
		b, err := cmd.Output()
		if err != nil {
			t.Fatalf("stock CLI %s: %v", args[0], err)
		}
		return strings.TrimSpace(string(b))
	}
	sh := `IFS= read -r line; printf 'actual:'; stty size; printf 'reply:%s\n\033[3' "$line"; exit 7`
	var sid string
	if stock != "" {
		sid = native("new", "probe", "--shell=none", "--keep-open", "--", "/bin/sh", "-c", sh)
	} else {
		v := call("session.create", obj{"initial_windows": []any{obj{"layout": obj{"block": obj{"flavor": "com.superlogical.terminal.shell", "options": obj{"shell": "none", "login": false, "command": []string{"/bin/sh", "-c", sh}, "exit": obj{"on_completion": false}}}}}}})
		sid = v["session_id"].(string)
	}
	call("session.attach_all", obj{"event_scope": "session"})
	target := obj{"session_id": sid, "block_id": "block:00000000-0000-0000-0000-000000000001", "data_ref_id": "terminal", "subprotocol": terminalProtocol}
	if _, code := rpc("data.connect", target); code != "conflict" {
		t.Fatal("attach_all admitted data ticket", code)
	}
	v := call("session.bootstrap", obj{"event_scope": "session", "preferred_session_id": sid, "data_tickets": []any{obj{"creator_name": "com.superlogical.terminal", "data_ref_id": "terminal", "subprotocol": terminalProtocol}}})
	grant := v["data_tickets"].([]any)[0].(obj)
	bid := grant["block_id"].(string)
	target["block_id"] = bid
	frame := func(d *websocket.Conn) []byte {
		typ, b, err := d.Read(ctx)
		if err != nil || typ != websocket.MessageBinary {
			t.Fatalf("binary message: %v, %v", typ, err)
		}
		return b
	}
	hello := func(tk, proto string) (*websocket.Conn, []byte) {
		b, err := base64.RawURLEncoding.DecodeString(tk)
		if err != nil {
			t.Fatal(err)
		}
		d := dial("data", proto)
		if err := d.Write(ctx, websocket.MessageBinary, append([]byte{1}, b...)); err != nil {
			t.Fatal(err)
		}
		return d, frame(d)
	}
	_, wrong := hello(grant["ticket"].(string), "rex.data.bytes.v1")
	if !bytes.Equal(wrong, []byte{0x82, 7}) {
		t.Fatal("wrong protocol not rejected")
	}
	_, used := hello(grant["ticket"].(string), terminalProtocol)
	if !bytes.Equal(used, []byte{0x82, 1}) {
		t.Fatal("reused ticket not rejected")
	}
	d, w := hello(call("data.connect", target)["ticket"].(string), terminalProtocol)
	if len(w) != 32 || w[0] != 0x81 || binary.LittleEndian.Uint32(w[20:]) != 60000 {
		t.Fatal("invalid welcome")
	}
	nonce := binary.LittleEndian.Uint64(w[24:])
	apc := []byte(fmt.Sprintf("\x1b_rex1;%d;", nonce))
	var initial []byte
	for !bytes.HasSuffix(initial, []byte("\x1b\\")) {
		initial = append(initial, frame(d)...)
	}
	if !bytes.HasPrefix(initial, []byte("GHOSTSNP\x01\x00")) || !bytes.Contains(initial, append(bytes.Clone(apc), []byte(`{"type":"resize","cols":80,"rows":24`)...)) {
		t.Fatal("missing Ghostty snapshot or initial resize")
	}
	_, busy := hello(call("data.connect", target)["ticket"].(string), terminalProtocol)
	if !bytes.Equal(busy, []byte{0x82, 2}) {
		t.Fatal("second HELLO to live source accepted")
	}
	cursor := s.Events.Tail()
	client := welcome["client"].(obj)
	c.CloseNow()
	// Wait for the server-side loss transition, not a sleep. The data
	// RESUME below then happens with no live control connection.
	lost := false
	for !lost {
		batch, wake := s.Events.Watch(cursor)
		cursor = batch.Next
		for _, e := range batch.Events {
			if e.Kind == "client.connection_changed" && bytes.Contains(e.Payload, []byte(client["id"].(string))) && bytes.Contains(e.Payload, []byte(`"lost"`)) {
				lost = true
				break
			}
		}
		if !lost {
			select {
			case <-wake:
			case <-ctx.Done():
				t.Fatal("control drop did not retain attachment")
			}
		}
	}
	d.CloseNow()
	resume := append([]byte{2}, w[1:17]...)
	resume = binary.LittleEndian.AppendUint64(resume, uint64(len(initial)))
	d = dial("data", terminalProtocol)
	if err := d.Write(ctx, websocket.MessageBinary, resume); err != nil {
		t.Fatal(err)
	}
	w2 := frame(d)
	if len(w2) != 32 || w2[0] != 0x81 || bytes.Equal(w[1:17], w2[1:17]) || nonce != binary.LittleEndian.Uint64(w2[24:]) {
		t.Fatal("resume failed to preserve stream and rotate capability")
	}
	c = dial("control", protocol)
	if err := wsjson.Write(ctx, c, obj{"type": "hello", "api_revision": 31, "reconnect_token": client["reconnect_token"]}); err != nil {
		t.Fatal(err)
	}
	var next obj
	if err := wsjson.Read(ctx, c, &next); err != nil {
		t.Fatal(err)
	}
	identity := next["client"].(obj)
	if identity["id"] != client["id"] || identity["resumed"] != true || identity["reconnect_token"] == client["reconnect_token"] {
		t.Fatal("control resume lost client identity or reused its token")
	}
	method := func(name string, args obj) {
		p := obj{"session_id": sid, "block_id": bid, "args": args}
		if stock != "" {
			raw, _ := json.Marshal(p)
			native("api", "call", "com.superlogical.terminal."+name, string(raw))
		} else {
			call("com.superlogical.terminal."+name, p)
		}
	}
	method("resize", obj{"columns": 91, "rows": 32})
	resized := frame(d)
	if !bytes.HasPrefix(resized, apc) || !bytes.Contains(resized, []byte(`"cols":91,"rows":32`)) {
		t.Fatal("wrong resize notification")
	}
	method("write", obj{"data": "wire-ok\n"})
	var live []byte
	for !bytes.Contains(live, []byte(`"exit_code":7`)) {
		live = append(live, frame(d)...)
	}
	if !bytes.Contains(live, append([]byte("actual:32 91\r\nreply:wire-ok\r\n\x1b[3\x18"), apc...)) {
		t.Fatal("missing PTY output/exit", string(live))
	}
	tk := call("data.connect", target)["ticket"].(string)
	call("session.detach", obj{"session_id": sid})
	_, rejected := hello(tk, terminalProtocol)
	if !bytes.Equal(rejected, []byte{0x82, 1}) {
		t.Fatal("detached ticket accepted")
	}
	_, _, err = d.Read(ctx)
	if err == nil {
		t.Fatal("detached data stream still live")
	}
}
