// Package serverlog writes the server's log as Rex does: text lines such as
// "2026/01/02 15:04:05 INFO  Rex server ready key=value", or JSON objects,
// to a stream that can be emptied before it grows past a size limit.
package serverlog

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const timeLayout = "2006/01/02 15:04:05"

// ParseLevel reads a --log-level value.
func ParseLevel(s string) (slog.Level, error) {
	switch s {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("invalid log level %q (want debug, info, warn, or error)", s)
}

// CheckFormat checks a --log-format value.
func CheckFormat(s string) error {
	if s != "text" && s != "json" {
		return fmt.Errorf("invalid log format %q (want text or json)", s)
	}
	return nil
}

// ParseSize reads a byte size: a number of bytes, optionally followed by B,
// KiB, MiB or GiB.
func ParseSize(s string) (int64, error) {
	num, mult := s, int64(1)
	for _, u := range []struct {
		suffix string
		n      int64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"B", 1}} {
		if v, ok := strings.CutSuffix(s, u.suffix); ok {
			num, mult = v, u.n
			break
		}
	}
	n, err := strconv.ParseInt(num, 10, 64)
	if err != nil || n < 0 || num == "" || num[0] == '+' || n > (1<<62)/mult {
		return 0, fmt.Errorf("invalid byte size %q (use bytes, KiB, MiB, or GiB)", s)
	}
	return n * mult, nil
}

// New makes a logger that writes FORMAT (text or json) at level and above.
func New(w io.Writer, format string, level slog.Level) *slog.Logger {
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level, ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) > 0 {
				return a
			}
			switch a.Key {
			case slog.TimeKey:
				return slog.String(slog.TimeKey, a.Value.Time().Format(timeLayout))
			case slog.LevelKey:
				return slog.String(slog.LevelKey, strings.ToLower(a.Value.String()))
			}
			return a
		}}))
	}
	return slog.New(&textHandler{out: &lockedWriter{w: w}, level: level})
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) write(b []byte) {
	l.mu.Lock()
	_, _ = l.w.Write(b)
	l.mu.Unlock()
}

type textHandler struct {
	out    *lockedWriter
	level  slog.Level
	attrs  string // preformatted " k=v" pairs
	prefix string // group prefix, such as "g."
}

func (h *textHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level }

func (h *textHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	t := r.Time
	if t.IsZero() {
		t = time.Now()
	}
	fmt.Fprintf(&b, "%s %-5s %s", t.Format(timeLayout), r.Level.String(), r.Message)
	b.WriteString(h.attrs)
	r.Attrs(func(a slog.Attr) bool {
		appendAttr(&b, h.prefix, a)
		return true
	})
	b.WriteByte('\n')
	h.out.write([]byte(b.String()))
	return nil
}

func (h *textHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	var b strings.Builder
	b.WriteString(h.attrs)
	for _, a := range attrs {
		appendAttr(&b, h.prefix, a)
	}
	c := *h
	c.attrs = b.String()
	return &c
}

func (h *textHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := *h
	c.prefix += name + "."
	return &c
}

func appendAttr(b *strings.Builder, prefix string, a slog.Attr) {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		if a.Key != "" {
			prefix += a.Key + "."
		}
		for _, g := range v.Group() {
			appendAttr(b, prefix, g)
		}
		return
	}
	if a.Equal(slog.Attr{}) {
		return
	}
	b.WriteByte(' ')
	b.WriteString(prefix + a.Key)
	b.WriteByte('=')
	var s string
	switch v.Kind() {
	case slog.KindTime:
		s = v.Time().Format(time.RFC3339Nano)
	case slog.KindAny:
		if err, ok := v.Any().(error); ok {
			s = err.Error()
		} else if m, ok := v.Any().(json.Marshaler); ok {
			if j, err := m.MarshalJSON(); err == nil {
				s = string(j)
			}
		} else {
			s = fmt.Sprint(v.Any())
		}
	default:
		s = v.String()
	}
	if needsQuoting(s) {
		s = strconv.Quote(s)
	}
	b.WriteString(s)
}

// needsQuoting follows log/slog's text handler.
func needsQuoting(s string) bool {
	if s == "" {
		return true
	}
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError || unicode.IsSpace(r) || !unicode.IsPrint(r) || r == '"' || r == '=' {
			return true
		}
		i += size
	}
	return false
}

// Open opens a log file at its end, for writing through Limited. A Unix
// log is opened for appending. A Windows handle opened for appending may
// only append and could never empty the log, so there the file is opened
// for writing and positioned at its end.
func Open(path string) (*os.File, error) {
	if runtime.GOOS != "windows" {
		return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Limited writes to a log file and empties it before a write would take it
// past Max bytes. Max 0 disables the limit.
type Limited struct {
	mu   sync.Mutex
	f    *os.File
	max  int64
	size int64
}

// NewLimited limits f, which must be a regular file, to max bytes.
func NewLimited(f *os.File, max int64) *Limited {
	l := &Limited{f: f, max: max}
	l.Resync()
	return l
}

// Resync reads the file's size again, after the file was reopened under
// the same descriptor.
func (l *Limited) Resync() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if fi, err := l.f.Stat(); err == nil {
		l.size = fi.Size()
	}
}

func (l *Limited) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.max > 0 && l.size+int64(len(p)) > l.max {
		if err := l.f.Truncate(0); err == nil {
			_, _ = l.f.Seek(0, io.SeekStart)
			l.size = 0
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return n, err
}

// IsRegular reports whether f is a regular file, such as a log that a
// service manager or server start opened.
func IsRegular(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode().IsRegular()
}
