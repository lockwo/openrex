package server

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRexTerminalPTY(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX shell for deterministic terminal output")
	}
	s := New()
	t.Cleanup(func() { s.Close() })
	a, err := s.create("sessions", launch{CWD: t.TempDir(), Argv: []string{"/bin/sh", "-c", `IFS= read -r answer; printf '\033]2;finished\007\033]7;file:///reported\007got:%s' "$answer"; exit 7`}, Exit: keepOpen})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.create("sessions", launch{CWD: t.TempDir(), Argv: []string{"/bin/cat"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	call := func(name string, session, block string, extra map[string]any, wantError bool) map[string]any {
		t.Helper()
		p := map[string]any{"session_id": session, "block_id": block}
		for k, v := range extra {
			p[k] = v
		}
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		out, handled, err := s.rexTerminalCall(ctx, name, raw)
		if !handled || (err != nil) != wantError {
			t.Fatalf("%s: handled=%v, err=%v", name, handled, err)
		}
		if wantError {
			return nil
		}
		raw, err = json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err = json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	method := func(name string, args map[string]any) map[string]any {
		return call("block.method", a.Session, a.Block, map[string]any{"method": name, "args": args}, false)
	}
	call("session.describe_block", b.Session, a.Block, nil, true)
	call("block.event", b.Session, a.Block, map[string]any{"event": map[string]any{"type": "paste", "payload": map[string]string{"text": "wrong"}}}, true)
	call("block.close", b.Session, a.Block, nil, true)
	call("block.close", a.Session, a.Block, map[string]any{"keep_last": true}, true)
	if p := method("process", map[string]any{}); p["last_exit"] != nil {
		t.Fatalf("running child: %+v", p)
	}
	text := "héllo"
	w := method("write", map[string]any{"data": text})
	if w["bytes_written"] != float64(len(text)) {
		t.Fatalf("write: %+v", w)
	}
	key := func(action string) map[string]any {
		return map[string]any{"key": map[string]any{"key": "enter", "action": action}}
	}
	call("client.key", a.Session, a.Block, key("release"), false)
	call("block.event", a.Session, a.Block, map[string]any{"event": map[string]any{"type": "paste", "payload": map[string]string{"text": "!"}}}, false)
	call("client.key", a.Session, a.Block, key("press"), false)
	term, err := s.get(a.Block, false)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-term.done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if p := method("process", map[string]any{}); p["last_exit"].(map[string]any)["exit_code"] != float64(7) {
		t.Fatalf("exited: %+v", p)
	}
	if got := method("title", map[string]any{})["title"]; got != "finished" {
		t.Fatalf("title = %v", got)
	}
	if got := method("pwd", map[string]any{})["pwd"]; got != "file:///reported" {
		t.Fatalf("pwd = %v", got)
	}
	got := method("format", map[string]any{"format": "text", "trim": true, "max_bytes": 4096})
	content := got["content"].(string)
	if !strings.Contains(content, "got:héllo!") || strings.Contains(content, "wrong") || got["eof"] != true || got["total"] != float64(len(content)) {
		t.Fatalf("capture: %+v", got)
	}
	first := method("format", map[string]any{"trim": true, "max_bytes": 1})
	part := first["content"].(string)
	next := method("blob_read", map[string]any{"id": first["id"], "offset": len(part)})
	if part+next["data"].(string) != content || next["eof"] != true {
		t.Fatalf("formatted pages do not reproduce screen: %+v", next)
	}
	call("block.method", b.Session, b.Block, map[string]any{"method": "blob_read", "args": map[string]any{"id": first["id"]}}, true)
	call("block.close", a.Session, a.Block, nil, false)
	if _, err := s.get(a.Block, false); err != noBlock {
		t.Fatalf("closed block: %v", err)
	}
	if _, err := s.get(b.Block, false); err != nil {
		t.Fatalf("unrelated terminal: %v", err)
	}
}

func TestRexTerminalSignalAndNumericExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix signal exit semantics")
	}
	s := New()
	t.Cleanup(func() { s.Close() })
	for _, tt := range []struct {
		cmd  string
		code int
	}{{"kill -TERM $$", -1}, {"exit 143", 143}} {
		id, err := s.create("sessions", launch{CWD: t.TempDir(), Argv: []string{"/bin/sh", "-c", tt.cmd}, Exit: keepOpen})
		if err != nil {
			t.Fatal(err)
		}
		term, err := s.get(id.Block, false)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-term.done:
		case <-time.After(5 * time.Second):
			t.Fatal("terminal did not exit")
		}
		var exit struct {
			Shell   int    `json:"exit_code"`
			Process *int   `json:"process_exit_code"`
			Error   string `json:"error"`
		}
		batch, _ := s.Events.Watch(0)
		for _, e := range batch.Events {
			if e.Kind == "terminal.child_exited" && e.Block == id.Block {
				if err := json.Unmarshal(e.Payload, &exit); err != nil {
					t.Fatal(err)
				}
			}
		}
		if exit.Shell != 143 || exit.Process == nil || *exit.Process != tt.code || exit.Error == "" {
			t.Fatalf("%q: wrong exit event %+v", tt.cmd, exit)
		}
	}
}

func TestRexTerminalMetadataAcrossReads(t *testing.T) {
	var p titleParser
	stream := "\x1b]7;file:///path one\x1b\\\x1b[?1;2004h"
	for i := range len(stream) {
		p.feed([]byte{stream[i]})
	}
	if p.pwd != "file:///path one" || !p.bracketedPaste {
		t.Fatalf("lost metadata: %+v", p)
	}
	p.feed([]byte("\x1b[?1l"))
	if !p.bracketedPaste {
		t.Fatal("unrelated mode changed")
	}
	p.feed([]byte("\x1bc"))
	if p.pwd != "" || p.bracketedPaste {
		t.Fatal("reset retained old metadata")
	}
}
