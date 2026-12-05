// Package relaylist reads the list of relays that pairing tunnels use, as
// Rex does: Superlogical publishes it at URL, and a copy is kept next to
// the tunnel's state so the server can restart without it.
//
// The relays are DERP servers. A server's tunnel and the device that pairs
// with it both look their relays up in this list by number.
package relaylist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"tailscale.com/tailcfg"
)

// URL is where Superlogical publishes the relay list. The stock Rex app
// reads the same list, so a server must use the relays it names.
// It is a variable so a backup release can name another list at link time
// (-ldflags -X github.com/lockwo/openrex/internal/pairing/relaylist.URL=...).
// The server's --pairing-relay-list overrides it.
var URL = "https://relays.superlogical.com/v1/relays.json"

// File is the name of the copy kept in the pairing directory.
const File = "relay-list.json"

const (
	defaultMaxAge = time.Hour
	fetchTimeout  = 30 * time.Second
	bodyLimit     = 1 << 20
)

// Relay states. Only active relays take new tunnels. A retired relay is
// gone; one in any other state still serves the tunnels it has.
const (
	Active  = "active"
	Retired = "retired"
)

// Relay is one relay of the list.
type Relay struct {
	ID       int    `json:"id"`
	Name     string `json:"name,omitempty"`
	Host     string `json:"host"`
	State    string `json:"state"`
	Port     int    `json:"port,omitempty"`
	STUNPort int    `json:"stun_port,omitempty"`
}

// List is the relay list.
type List struct {
	MaxAgeSeconds int     `json:"max_age_seconds"`
	Message       string  `json:"message"`
	Relays        []Relay `json:"relays"`
}

// Relay returns the relay numbered id.
func (l List) Relay(id int) (Relay, bool) {
	for _, r := range l.Relays {
		if r.ID == id {
			return r, true
		}
	}
	return Relay{}, false
}

// MaxAge is how long the list may be used before it is fetched again.
func (l List) MaxAge() time.Duration {
	if l.MaxAgeSeconds <= 0 {
		return defaultMaxAge
	}
	return time.Duration(l.MaxAgeSeconds) * time.Second
}

// Parse reads a relay list and checks each relay.
func Parse(b []byte) (List, error) {
	var l List
	if err := json.Unmarshal(b, &l); err != nil {
		return List{}, fmt.Errorf("relay list is not valid: %w", err)
	}
	seen := map[int]bool{}
	for i, r := range l.Relays {
		switch {
		case r.ID <= 0 || r.ID > 0xffff:
			return List{}, fmt.Errorf("relay list is not valid: relay %d has number %d", i, r.ID)
		case seen[r.ID]:
			return List{}, fmt.Errorf("relay list is not valid: it lists relay %d twice", r.ID)
		case r.State == "":
			return List{}, fmt.Errorf("relay list is not valid: relay %d has no state", r.ID)
		case r.Port < 0 || r.Port > 0xffff || r.STUNPort < -1 || r.STUNPort > 0xffff:
			return List{}, fmt.Errorf("relay list is not valid: relay %d has a bad port", r.ID)
		}
		host, err := normalizeHost(r.Host)
		if err != nil {
			return List{}, fmt.Errorf("relay list is not valid: relay %d: %w", r.ID, err)
		}
		l.Relays[i].Host = host
		seen[r.ID] = true
	}
	return l, nil
}

func normalizeHost(h string) (string, error) {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if h == "" || strings.ContainsAny(h, "/:@ ") {
		return "", fmt.Errorf("host %q is not a host name", h)
	}
	return h, nil
}

// Region is the DERP region a tunnel uses to reach relay r.
func Region(r Relay) *tailcfg.DERPRegion {
	id := tailcfg.DERPRegionID(r.ID)
	n := strconv.Itoa(r.ID)
	return &tailcfg.DERPRegion{
		RegionID:   id,
		RegionCode: "rex" + n,
		RegionName: r.Name,
		Nodes: []*tailcfg.DERPNode{{
			Name:     n + "a",
			RegionID: id,
			HostName: r.Host,
			STUNPort: r.STUNPort,
			DERPPort: r.Port,
		}},
	}
}

// copyFile is the kept copy of the list.
type copyFile struct {
	URL       string          `json:"url"`
	ETag      string          `json:"etag,omitempty"`
	FetchedAt time.Time       `json:"fetched_at"`
	List      json.RawMessage `json:"list"`
}

// StatusError is a reply from the list's server that isn't the list.
type StatusError struct{ Code int }

func (e *StatusError) Error() string {
	return fmt.Sprintf("the relay list server answered %d %s", e.Code, http.StatusText(e.Code))
}

// Source fetches the list and keeps its copy in a directory.
type Source struct {
	URL       string
	Dir       string
	Client    *http.Client
	UserAgent string
	Now       func() time.Time

	mu        sync.Mutex
	list      List
	etag      string
	fetchedAt time.Time
	loaded    bool
}

// NewSource keeps the copy of the list at URL in dir.
func NewSource(dir, userAgent string) *Source {
	return &Source{URL: URL, Dir: dir, UserAgent: userAgent}
}

func (s *Source) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Source) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	return &http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" {
			return errors.New("the relay list redirects away from HTTPS")
		}
		if len(via) >= 10 {
			return errors.New("the relay list redirects too often")
		}
		return nil
	}}
}

// load reads the kept copy once. The caller holds s.mu.
func (s *Source) loadLocked() {
	if s.loaded {
		return
	}
	s.loaded = true
	b, err := os.ReadFile(filepath.Join(s.Dir, File))
	if err != nil {
		return
	}
	var c copyFile
	if json.Unmarshal(b, &c) != nil || c.URL != s.URL {
		return
	}
	l, err := Parse(c.List)
	if err != nil {
		return
	}
	s.list, s.etag, s.fetchedAt = l, c.ETag, c.FetchedAt
}

// Get returns the list, fetching it when the kept copy is older than its
// maximum age. A copy that can't be refreshed is still used.
func (s *Source) Get(ctx context.Context) (List, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	if !s.fetchedAt.IsZero() && s.now().Sub(s.fetchedAt) < s.list.MaxAge() {
		return s.list, nil
	}
	err := s.fetchLocked(ctx)
	if err != nil && s.fetchedAt.IsZero() {
		return List{}, fmt.Errorf("fetching relay list: %w", err)
	}
	return s.list, nil
}

func (s *Source) fetchLocked(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return err
	}
	if s.UserAgent != "" {
		req.Header.Set("User-Agent", s.UserAgent)
	}
	req.Header.Set("Accept", "application/json")
	if s.etag != "" && !s.fetchedAt.IsZero() {
		req.Header.Set("If-None-Match", s.etag)
	}
	res, err := s.client().Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusNotModified:
		if s.fetchedAt.IsZero() {
			return &StatusError{res.StatusCode}
		}
		s.fetchedAt = s.now()
		s.saveLocked()
		return nil
	case http.StatusOK:
	default:
		return &StatusError{res.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, bodyLimit+1))
	if err != nil {
		return fmt.Errorf("reading relay list: %w", err)
	}
	if len(body) > bodyLimit {
		return errors.New("the relay list is too long")
	}
	l, err := Parse(body)
	if err != nil {
		return err
	}
	s.list, s.etag, s.fetchedAt = l, res.Header.Get("ETag"), s.now()
	s.saveLocked()
	return nil
}

// saveLocked replaces the kept copy. A copy that can't be saved is
// fetched again on the next start.
func (s *Source) saveLocked() {
	list, err := json.Marshal(s.list)
	if err != nil {
		return
	}
	b, err := json.Marshal(copyFile{URL: s.URL, ETag: s.etag, FetchedAt: s.fetchedAt, List: list})
	if err != nil || os.MkdirAll(s.Dir, 0o700) != nil {
		return
	}
	tmp, err := os.CreateTemp(s.Dir, "."+File+"-*")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err == nil {
		_ = os.Chmod(tmp.Name(), 0o644)
		_ = os.Rename(tmp.Name(), filepath.Join(s.Dir, File))
	}
}
