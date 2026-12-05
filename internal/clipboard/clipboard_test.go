package clipboard

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestSplitAndCancelledOSC52(t *testing.T) {
	var p Parser
	var got []string
	collect := func(s string) { got = append(got, s) }
	stream := "banner\x1b]52;c;Y2F0\x1b\\\x1b]52;;w6k\a" + // ST, BEL, raw base64
		"\x1b]52;cp;YQ==\a\x1b]52;c;?\a\x1b]52;c;YQ\x18\a" +
		"\x1b]52;c;YWJjZ?==\a\x1b]52;c;/w==\a\x1b]52;c;YQ=\a\x1b]52;c;\a" +
		"\x1bPstuff\x1b]52;c;YQ==\a\x1b\\\x1b]5522;c;YQ==\a\x9d52;c;YQ==\x9c" +
		"\x1b]52;p;ZW5k\a"
	for i := range len(stream) {
		p.Feed([]byte{stream[i]}, collect)
	}
	if !slices.Equal(got, []string{"cat", "é", "end"}) {
		t.Fatalf("copies: %q", got)
	}
}

func TestOversizedAndUnterminatedWritesAreDiscarded(t *testing.T) {
	var p Parser
	var got []string
	collect := func(s string) { got = append(got, s) }
	p.Feed([]byte("\x1b]52;c;"), collect)
	part := []byte(strings.Repeat("AAAA", 4096))
	for n := 0; n <= maxEncoded; n += len(part) {
		p.Feed(part, collect)
	}
	p.Feed([]byte("AAAA\a\x1b]52;c;YQ==\a\x1b]52;c;eg=="), collect)
	if !slices.Equal(got, []string{"a"}) {
		t.Fatal("oversized or incomplete copy published")
	}
}

func TestPinnedUTF8AndJSONBudget(t *testing.T) {
	var c Cache
	e := c.Store("猫<&\n\u2028z")
	c.Store("replaced")
	for _, tc := range []struct {
		offset, budget int
		data           string
		eof            bool
	}{{0, 1, "猫", false}, {0, 8, "猫", false}, {0, 9, "猫<", false}, {3, 12, "<&", false}, {5, 8, "\n\u2028", false}, {9, 1, "z", true}, {100, 1, "", true}} {
		p, err := c.Read(Cursor{e.ID, tc.offset, tc.budget})
		if err != nil || p != (Page{e.ID, tc.data, 10, tc.eof}) {
			t.Fatalf("read %+v: %+v, %v", tc, p, err)
		}
	}
	for _, q := range []Cursor{{ID: -1}, {Offset: -1}, {MaxBytes: -1}} {
		if _, err := c.Read(q); !errors.Is(err, ErrCursor) {
			t.Fatalf("invalid cursor %+v: %v", q, err)
		}
	}
	s := strings.Repeat("a", maxPage+1)
	c.Store(s)
	for _, q := range []Cursor{{}, {MaxBytes: maxPage * 2}} {
		p, err := c.Read(q)
		limit := defaultPage
		if q.MaxBytes != 0 {
			limit = maxPage
		}
		if err != nil || len(p.Data) != limit || p.EOF || p.Total != len(s) {
			t.Fatalf("budget %v: bytes %d, eof %v, err %v", q, len(p.Data), p.EOF, err)
		}
	}
}

func TestExpiryAndEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Cache
		e := c.Store("first")
		time.Sleep(59 * time.Second)
		newer := c.Store("second")
		if p, err := c.Read(Cursor{ID: e.ID}); err != nil || p.Data != "first" {
			t.Fatal(p, err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if _, err := c.Read(Cursor{ID: e.ID}); !errors.Is(err, ErrNotFound) || c.Inline(e).Text != "" {
			t.Fatal("expired copy is still readable")
		}
		if p, err := c.Read(Cursor{}); err != nil || p.ID != newer.ID {
			t.Fatal("expiry removed a later copy")
		}
		for range 4 {
			c.Store("other")
		}
		if _, err := c.Read(Cursor{ID: newer.ID}); !errors.Is(err, ErrNotFound) {
			t.Fatal("fifth copy did not evict the oldest")
		}
		s := strings.Repeat("a", cacheBytes/4+1)
		first := c.Store(s)
		for range 3 {
			c.Store(s)
		}
		if _, err := c.Read(Cursor{ID: first.ID}); !errors.Is(err, ErrNotFound) {
			t.Fatal("cache exceeded aggregate byte cap")
		}
	})
}

func TestInlineBudgetIncludesEscapingAndEnvelope(t *testing.T) {
	var c Cache
	for _, text := range []string{"small", strings.Repeat("a", defaultPage-32), strings.Repeat("a", defaultPage-31), strings.Repeat("&", 8192)} {
		e := c.Store(text)
		if e.Text != "" {
			t.Fatal("replayable metadata includes plaintext")
		}
		full := Event{Text: text, Bytes: len(text), ID: e.ID}
		b, _ := json.Marshal(full)
		if got := c.Inline(e); (got.Text == text) != (len(b) <= defaultPage) {
			t.Fatalf("wrong inline decision for %d encoded bytes", len(b))
		}
	}
}
