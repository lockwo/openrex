package clipboard

import (
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/lockwo/openrex/internal/jsonpage"
)

const (
	defaultPage = 48 << 10
	maxPage     = 960 << 10
	cacheBytes  = 16 << 20
	lifetime    = time.Minute
)

var ErrNotFound = errors.New("program copy not found")
var ErrCursor = errors.New("id, offset and max_bytes must not be negative")

type Cursor struct {
	ID       int64 `json:"id"`
	Offset   int   `json:"offset"`
	MaxBytes int   `json:"max_bytes"`
}

type Page struct {
	ID    int64  `json:"id"`
	Data  string `json:"data"`
	Total int    `json:"total"`
	EOF   bool   `json:"eof"`
}

type Event struct {
	Text  string `json:"text,omitempty"`
	ID    int64  `json:"id"`
	Bytes int    `json:"bytes,omitempty"`
}

type entry struct {
	text   string
	expiry time.Time
	inline bool
}

// Cache belongs to one terminal. A single timer frees expired contents even
// if the client never reads again. Neither reads nor reconnects extend TTL.
type Cache struct {
	mu    sync.Mutex
	slots [4]entry
	last  int64
	count int
	bytes int
	timer *time.Timer
}

func (c *Cache) slot(id int64) *entry { return &c.slots[(id-1)%int64(len(c.slots))] }
func (c *Cache) oldest() *entry       { return c.slot(c.last - int64(c.count) + 1) }

func (c *Cache) removeOldest() {
	e := c.oldest()
	c.bytes -= len(e.text)
	*e = entry{}
	c.count--
}

func (c *Cache) expire(now time.Time) {
	for c.count > 0 && !c.oldest().expiry.After(now) {
		c.removeOldest()
	}
}

func (c *Cache) reap() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire(time.Now())
	if c.count == 0 {
		c.timer = nil
	} else {
		c.timer.Reset(time.Until(c.oldest().expiry))
	}
}

// Store returns metadata for event publication. The bounded event journal
// stores no text. Inline reconstructs the wire payload for live subscribers.
func (c *Cache) Store(text string) Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.expire(now)
	for c.count > 0 && (c.count == len(c.slots) || c.bytes+len(text) > cacheBytes) {
		c.removeOldest()
	}
	c.last++
	c.count++
	c.bytes += len(text)
	e := Event{ID: c.last, Bytes: len(text)}
	inline := false
	if len(text) > 0 && len(text) < defaultPage {
		// Match the 48 KiB limit on the *whole* marshaled event payload.
		overhead := len(`{"text":"","id":,"bytes":}`) + len(strconv.FormatInt(e.ID, 10)) + len(strconv.Itoa(e.Bytes))
		inline = jsonpage.Prefix(text, defaultPage-overhead) == len(text)
	}
	*c.slot(e.ID) = entry{text, now.Add(lifetime), inline}
	if c.timer == nil {
		c.timer = time.AfterFunc(lifetime, c.reap)
	}
	return e
}

func (c *Cache) lookup(id int64) (int64, entry, bool) {
	if c == nil {
		return 0, entry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire(time.Now())
	if id == 0 {
		id = c.last
	}
	if c.count == 0 || id <= c.last-int64(c.count) || id > c.last {
		return 0, entry{}, false
	}
	return id, *c.slot(id), true
}

func (c *Cache) Inline(event Event) Event {
	if _, e, ok := c.lookup(event.ID); ok && e.inline {
		event.Text = e.text
	}
	return event
}

func (c *Cache) Read(q Cursor) (Page, error) {
	if q.ID < 0 || q.Offset < 0 || q.MaxBytes < 0 {
		return Page{}, ErrCursor
	}
	id, item, ok := c.lookup(q.ID)
	if !ok {
		return Page{}, ErrNotFound
	}
	limit := min(q.MaxBytes, maxPage)
	if limit == 0 {
		limit = defaultPage
	}
	text := item.text[min(q.Offset, len(item.text)):]
	n := jsonpage.Prefix(text, limit)
	return Page{id, text[:n], len(item.text), n == len(text)}, nil
}
