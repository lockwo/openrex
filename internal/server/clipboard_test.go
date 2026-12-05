package server

import (
	"encoding/json"
	"runtime"
	"testing"
	"time"

	"github.com/lockwo/openrex/internal/clipboard"
)

func TestProgramClipboardLiveOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX printf to generate terminal control strings")
	}
	s := New()
	t.Cleanup(func() { s.Close() })
	id, err := s.create("sessions", launch{CWD: t.TempDir(), Argv: []string{"/bin/sh", "-c", `printf '\033]52;c;b25l\007\033]52;c;dHdv\007\033]52;c;ZW5k\033\\'`}, Exit: keepOpen})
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
		t.Fatal("timed out waiting for program copies")
	}
	args, _ := json.Marshal(map[string]any{"session_id": id.Session, "block_id": id.Block})
	read := func() clipboard.Page {
		t.Helper()
		v, err := s.RexCall(t.Context(), "", "com.superlogical.terminal.clipboard_read", args)
		if err != nil {
			t.Fatal(err)
		}
		return v.(clipboard.Page)
	}
	p := read()
	if p != (clipboard.Page{ID: 2, Total: 3, Data: "end", EOF: true}) {
		t.Fatalf("burst should retain first and last: %+v", p)
	}
	if _, err := term.output(t.Context(), 0, false); err != nil {
		t.Fatal(err)
	}
	if _, err := term.rexFormat(json.RawMessage(`{"format":"text"}`)); err != nil {
		t.Fatal(err)
	}
	if again := read(); again != p {
		t.Fatal("scrollback replay created a copy", again)
	}
	batch, _ := s.Events.Watch(0)
	var seen []clipboard.Event
	for _, event := range batch.Events {
		if event.Kind != "terminal.clipboard_written" {
			continue
		}
		var journal, delivered clipboard.Event
		if err := json.Unmarshal(event.Payload, &journal); err != nil || journal.Text != "" {
			t.Fatal("replayable body", journal, err)
		}
		if err := json.Unmarshal(s.RexClipboardEvent(id.Session, id.Block, event.Payload), &delivered); err != nil {
			t.Fatal(err)
		}
		seen = append(seen, delivered)
	}
	if len(seen) != 2 || seen[0].Text != "one" || seen[1].Text != "end" || seen[1].Bytes != 3 || seen[1].ID != p.ID {
		t.Fatalf("wire events: %+v", seen)
	}
	wrong, _ := json.Marshal(map[string]any{"session_id": "unrelated", "block_id": id.Block})
	if _, err := s.RexCall(t.Context(), "", "com.superlogical.terminal.clipboard_read", wrong); err == nil {
		t.Fatal("could read another session's program copy")
	}
}
