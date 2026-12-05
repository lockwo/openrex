package serverlog

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{"0": 0, "1048576": 1 << 20, "10B": 10, "50MiB": 50 << 20, "2KiB": 2048, "10GiB": 10 << 30} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "-1", "10MB", "10K", "1.5MiB", "10 MiB", "10mib", "10b", "+5"} {
		if _, err := ParseSize(in); err == nil || err.Error() != `invalid byte size "`+in+`" (use bytes, KiB, MiB, or GiB)` {
			t.Errorf("ParseSize(%q) = %v", in, err)
		}
	}
}

func TestTextFormat(t *testing.T) {
	var b bytes.Buffer
	New(&b, "text", slog.LevelInfo).With("command", "openrex server run").Info("Rex server ready", "endpoint", "unix:///a b", "exit_empty", false)
	line := b.String()
	if !strings.HasSuffix(line, ` INFO  Rex server ready command="openrex server run" endpoint="unix:///a b" exit_empty=false`+"\n") {
		t.Fatalf("line %q", line)
	}
}

// The log is emptied before a write would take it past the limit.
func TestLimitedEmptiesLog(t *testing.T) {
	f, err := Open(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	l := NewLimited(f, 10)
	for _, s := range []string{"12345", "6789", "abcdef"} {
		if _, err := l.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(f.Name())
	if string(data) != "abcdef" {
		t.Fatalf("log %q", data)
	}
}
