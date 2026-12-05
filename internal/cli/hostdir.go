package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gofrs/flock"
	"github.com/lockwo/openrex/internal/home"
	"github.com/lockwo/openrex/internal/hosts"
)

// The host directory is every host a command knows by label: the hosts of
// this machine's own server, and those of the home when the home is another
// server. When the home cannot be reached, the directory shows the copy of
// its hosts saved the last time it was, and changes meant for it are held
// on this machine until a hosts command reaches it again.

// hostEntry is one host of the directory.
type hostEntry struct {
	rec *hosts.Record
	// fromHome marks a host of a home other than this machine.
	fromHome bool
	// held marks a host added while the home was away and not sent yet.
	held bool
}

type hostDirectory struct {
	home home.Record
	// local is this machine's server, nil when it could not be reached.
	local *client
	// remote is the home's server when the home is another one.
	remote *client
	// reached says the home answered.
	reached bool
	// dir keeps the home's copy and held changes.
	dir  string
	lock *flock.Flock
	// homeHosts are the hosts the home has, or had when last reached.
	homeHosts []*hosts.Record
	// seen is when the copy was saved, zero when there is no copy.
	seen     time.Time
	held     heldChanges
	entries  []hostEntry
	warnings []hostWarning
}

// directoryOptions say what opening the directory may do besides reading.
type directoryOptions struct {
	// deliver sends held changes to a home that answers.
	deliver bool
	// lookup only finds a label: it starts no server and saves nothing.
	lookup bool
	// stderr receives the report of a delivery.
	stderr io.Writer
}

// stateDir is OpenRex's state directory, which holds home.json and what
// this machine keeps of a home.
func homeStateDir() (string, error) {
	dir, err := defaultStateDir()
	if err != nil {
		return "", fail(1, "%v", err)
	}
	return dir, nil
}

func resolveHome() (home.Record, string, error) {
	dir, err := homeStateDir()
	if err != nil {
		return home.Record{}, "", err
	}
	rec, err := home.Resolve(dir)
	if err != nil {
		return home.Record{}, "", fail(1, "%v", err)
	}
	return rec, dir, nil
}

// dialHome is a client for a home other than this machine. No server is
// started for it.
func dialHome(endpoint string) (*client, error) {
	s, err := parseServer(endpoint)
	if err != nil {
		return nil, err
	}
	return &client{srv: s, info: cliInfo()}, nil
}

// reach opens the client's connection, worded as the home's.
func (c *client) reachHome(ctx context.Context, name string) error {
	if _, err := c.control(ctx); err != nil {
		if errors.Is(c.dialErr, context.DeadlineExceeded) && ctx.Err() == nil {
			return fail(4, "home %s is unreachable: connecting to the home at %s timed out after %s; increase --timeout: %v", name, c.srv.Name, requestTimeout, context.DeadlineExceeded)
		}
		return fail(4, "home %s is unreachable: %s", name, err.Error())
	}
	return nil
}

// listHosts is a server's hosts.list: its hosts, the problems it found
// with the ones its configuration declares, named after server, and the
// hash that identifies the list.
func (c *client) listHosts(ctx context.Context, server string) ([]*hosts.Record, []hostWarning, string, error) {
	var res struct {
		Hosts       []json.RawMessage  `json:"hosts"`
		Diagnostics []hosts.Diagnostic `json:"diagnostics"`
		Hash        string             `json:"hash"`
	}
	if err := c.rpc(ctx, "hosts.list", nil, &res); err != nil {
		return nil, nil, "", err
	}
	list := make([]*hosts.Record, 0, len(res.Hosts))
	for _, raw := range res.Hosts {
		r, err := hosts.DecodeRecord(raw)
		if err != nil {
			return nil, nil, "", fail(4, "invalid server response: %v", err)
		}
		list = append(list, r)
	}
	warnings := []hostWarning{}
	for _, d := range res.Diagnostics {
		message := d.Message
		if d.Source != "" {
			message = d.Source + ": " + message
		}
		warnings = append(warnings, hostWarning{server, message})
	}
	return list, warnings, res.Hash, nil
}

func (c *client) hostList(ctx context.Context) ([]*hosts.Record, []hostWarning, error) {
	list, warnings, _, err := c.listHosts(ctx, "this machine")
	if err != nil {
		var f *rpcFailure
		if !errors.As(err, &f) {
			return nil, nil, fail(4, "home this machine is unreachable: %v", err)
		}
		return nil, nil, err
	}
	return list, warnings, nil
}

// openHosts reads the host directory.
func openHosts(ctx context.Context, opt directoryOptions) (*hostDirectory, error) {
	rec, stateDir, err := resolveHome()
	if err != nil {
		return nil, err
	}
	d := &hostDirectory{home: rec}
	if rec.IsThisMachine() {
		if d.local, err = d.connectLocal(opt); err != nil {
			return nil, fail(4, "home this machine is unreachable: %v", err)
		}
		list, warnings, err := d.local.hostList(ctx)
		if err != nil {
			d.close()
			return nil, err
		}
		for _, r := range list {
			d.entries = append(d.entries, hostEntry{rec: r})
		}
		d.entries = sortedEntries(d.entries)
		d.warnings = warnings
		return d, nil
	}
	if err := d.openHome(ctx, stateDir, opt); err != nil {
		d.close()
		return nil, err
	}
	var local []*hosts.Record
	if d.local, err = d.connectLocal(opt); err == nil {
		var warnings []hostWarning
		local, warnings, _, err = d.local.listHosts(ctx, "this machine")
		var f *rpcFailure
		if errors.As(err, &f) {
			d.close()
			return nil, err
		}
		d.warnings = append(d.warnings, warnings...)
	}
	if err != nil {
		d.local = nil
		d.warnings = append(d.warnings, hostWarning{"this machine", "its hosts are missing because its server is not reachable: " + err.Error()})
	}
	d.merge(local)
	return d, nil
}

func (d *hostDirectory) connectLocal(opt directoryOptions) (*client, error) {
	if !opt.lookup {
		return connectLocal()
	}
	s, _, err := localServer()
	if err != nil {
		return nil, err
	}
	if s.IsLocal() && !s.Listening() {
		return nil, fail(4, "no OpenRex server is running at %s", s.Path)
	}
	return &client{srv: s, info: cliInfo()}, nil
}

// openHome reaches the home, or else reads what this machine knows of it.
func (d *hostDirectory) openHome(ctx context.Context, stateDir string, opt directoryOptions) error {
	d.dir = home.DataDir(stateDir, d.home)
	held, err := readHeld(d.heldPath())
	if err != nil {
		return err
	}
	d.held = held
	name := d.home.Name()
	if d.remote, err = dialHome(d.home.Endpoint); err != nil {
		return err
	}
	list, warnings, hash, err := d.remote.listHosts(ctx, name)
	var f *rpcFailure
	switch {
	case errors.As(err, &f):
		return err
	case err != nil:
		if d.homeHosts, d.seen, err = readCopy(d.copyPath()); err != nil {
			d.warnings = append(d.warnings, hostWarning{name, "the copy of its hosts cannot be read: " + err.Error()})
		}
		return nil
	}
	d.reached = true
	if opt.deliver && !d.held.empty() {
		if err := d.deliver(ctx, opt.stderr); err != nil {
			return err
		}
		if list, warnings, hash, err = d.remote.listHosts(ctx, name); err != nil {
			return err
		}
	}
	d.homeHosts = list
	d.warnings = append(d.warnings, warnings...)
	if !opt.lookup {
		d.saveCopy(hash)
	}
	return nil
}

func (d *hostDirectory) copyPath() string { return filepath.Join(d.dir, "hosts", "everywhere.json") }
func (d *hostDirectory) heldPath() string {
	return filepath.Join(d.dir, "hosts", "everywhere.waiting.json")
}

// merge lists this machine's hosts and the home's, with the changes held
// for the home applied. A host of this machine wins over a host of the
// home with its ID or its label.
func (d *hostDirectory) merge(local []*hosts.Record) {
	ids := map[string]bool{}
	for _, r := range local {
		ids[r.ID] = true
		d.entries = append(d.entries, hostEntry{rec: r})
	}
	known := map[string]bool{}
	var homeEntries []hostEntry
	for _, r := range d.homeHosts {
		known[r.ID] = true
		homeEntries = append(homeEntries, hostEntry{rec: r, fromHome: true})
	}
	for _, put := range d.held.puts {
		e := hostEntry{rec: put, fromHome: true, held: !known[put.ID]}
		if i := indexEntry(homeEntries, put.ID); i >= 0 {
			homeEntries[i] = e
		} else {
			homeEntries = append(homeEntries, e)
		}
	}
	for _, id := range d.held.removals {
		if i := indexEntry(homeEntries, id); i >= 0 {
			homeEntries = append(homeEntries[:i], homeEntries[i+1:]...)
		}
	}
	for _, e := range homeEntries {
		if ids[e.rec.ID] {
			continue
		}
		if other := findHost(local, e.rec.Label); other != nil {
			d.warnings = append(d.warnings, hostWarning{d.home.Name(), fmt.Sprintf("the host %q at %s is left out, because the label %q is already used by the host at %s on this machine", e.rec.Label, firstEndpoint(e.rec), other.Label, firstEndpoint(other))})
			continue
		}
		d.entries = append(d.entries, e)
	}
	d.entries = sortedEntries(d.entries)
}

func firstEndpoint(r *hosts.Record) string {
	if len(r.Endpoints) > 0 {
		return r.Endpoints[0]
	}
	return ""
}

func indexEntry(entries []hostEntry, id string) int {
	for i, e := range entries {
		if e.rec.ID == id {
			return i
		}
	}
	return -1
}

func sortedEntries(entries []hostEntry) []hostEntry {
	byRec := make(map[*hosts.Record]hostEntry, len(entries))
	list := make([]*hosts.Record, len(entries))
	for i, e := range entries {
		byRec[e.rec] = e
		list[i] = e.rec
	}
	out := make([]hostEntry, len(entries))
	for i, r := range hosts.Sorted(list) {
		out[i] = byRec[r]
	}
	return out
}

// find is the entry with label, ignoring case.
func (d *hostDirectory) find(label string) *hostEntry {
	for i := range d.entries {
		if strings.EqualFold(d.entries[i].rec.Label, label) {
			return &d.entries[i]
		}
	}
	return nil
}

func (d *hostDirectory) records() []*hosts.Record {
	list := make([]*hosts.Record, len(d.entries))
	for i, e := range d.entries {
		list[i] = e.rec
	}
	return list
}

// away reports whether the home is another server that did not answer.
func (d *hostDirectory) away() bool { return !d.home.IsThisMachine() && !d.reached }

// target is the server that keeps an entry.
func (d *hostDirectory) target(e *hostEntry) *client {
	if e.fromHome {
		return d.remote
	}
	return d.local
}

func (d *hostDirectory) close() {
	for _, c := range []*client{d.local, d.remote} {
		if c != nil {
			c.close()
		}
	}
	if d.lock != nil {
		_ = d.lock.Unlock()
	}
}

// notice is what a listing says first about a home that did not answer.
func (d *hostDirectory) notice() string {
	if !d.away() {
		return ""
	}
	if d.seen.IsZero() {
		return fmt.Sprintf("%s is not reachable, and its hosts are unknown because it was never reached from this machine.", d.home.Name())
	}
	return fmt.Sprintf("%s is not reachable. Showing its hosts as of %s ago.", d.home.Name(), age(time.Since(d.seen)))
}

// changed lists the home again after a change, so the copy stays current.
func (d *hostDirectory) changed(ctx context.Context) {
	if list, _, hash, err := d.remote.listHosts(ctx, d.home.Name()); err == nil {
		d.homeHosts = list
		d.saveCopy(hash)
	}
}

// saveCopy keeps the home's hosts for when it cannot be reached.
func (d *hostDirectory) saveCopy(hash string) {
	b, err := hosts.EncodeFile(d.homeHosts, nil)
	if err == nil {
		seen, _ := json.Marshal(time.Now().UTC())
		b = fmt.Appendf(bytes.TrimSuffix(b, []byte("\n}\n")), ",\n  \"hash\": %q,\n  \"seen\": %s\n}\n", hash, seen)
		err = home.WriteFileAtomic(d.copyPath(), b)
	}
	if err != nil {
		d.warnings = append(d.warnings, hostWarning{d.home.Name(), "a copy of its hosts cannot be saved: " + err.Error()})
	}
}

// readCopy reads the saved copy of a home's hosts. A copy that cannot be
// parsed counts as none.
func readCopy(path string) ([]*hosts.Record, time.Time, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("read cached layer %s: %v", path, err)
	}
	var raw struct {
		Version int               `json:"version"`
		Entries []json.RawMessage `json:"entries"`
		Seen    time.Time         `json:"seen"`
	}
	if json.Unmarshal(b, &raw) != nil || raw.Version != 1 || raw.Seen.IsZero() {
		return nil, time.Time{}, nil
	}
	list := make([]*hosts.Record, 0, len(raw.Entries))
	for _, entry := range raw.Entries {
		r, err := hosts.DecodeRecord(entry)
		if err != nil || r.ID == "" {
			return nil, time.Time{}, nil
		}
		list = append(list, r)
	}
	return list, raw.Seen, nil
}

// heldChanges are the changes for a home that did not answer: hosts to put
// and the IDs of hosts to remove.
type heldChanges struct {
	puts     []*hosts.Record
	removals []string
}

func (h heldChanges) empty() bool { return len(h.puts) == 0 && len(h.removals) == 0 }

func readHeld(path string) (heldChanges, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return heldChanges{}, nil
	}
	held := func(format string, a ...any) error {
		return fail(1, "%s (fix or remove the file to change hosts again)", fmt.Sprintf(format, a...))
	}
	if err != nil {
		return heldChanges{}, held("the held change %s cannot be read: %v", path, err)
	}
	var raw struct {
		Version  int               `json:"version"`
		Entries  []json.RawMessage `json:"entries"`
		Removals []struct {
			ID string `json:"id"`
		} `json:"removals"`
	}
	if b = bytes.TrimSpace(b); len(b) == 0 || b[0] != '{' || json.Unmarshal(b, &raw) != nil {
		return heldChanges{}, held("the held change %s is not a JSON object", path)
	}
	if raw.Version != 1 {
		return heldChanges{}, held("the held change %s has version %d, but this OpenRex reads only version 1", path, raw.Version)
	}
	var h heldChanges
	for i, entry := range raw.Entries {
		r, err := hosts.DecodeRecord(entry)
		if err == nil && r.ID == "" {
			err = errors.New("has no id")
		}
		if err != nil {
			return heldChanges{}, held("the held change %s: entries[%d]: %v", path, i, err)
		}
		h.puts = append(h.puts, r)
	}
	for _, r := range raw.Removals {
		h.removals = append(h.removals, r.ID)
	}
	return h, nil
}

// saveHeld writes the held changes, removing the file when none are left.
func (d *hostDirectory) saveHeld() error {
	if err := d.lockHeld(); err != nil {
		return err
	}
	path := d.heldPath()
	if d.held.empty() {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fail(1, "%v", err)
		}
		return nil
	}
	b, err := hosts.EncodeFile(d.held.puts, d.held.removals)
	if err == nil {
		err = home.WriteFileAtomic(path, b)
	}
	if err != nil {
		return fail(1, "%v", err)
	}
	return nil
}

// lockHeld takes the lock that keeps two commands from changing the held
// changes at once. Commands that only read them do not take it.
func (d *hostDirectory) lockHeld() error {
	if d.lock != nil {
		return nil
	}
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return fail(1, "%v", err)
	}
	lock := flock.New(filepath.Join(d.dir, ".lock"))
	if err := lock.Lock(); err != nil {
		return fail(1, "%v", err)
	}
	d.lock = lock
	return nil
}

// hold keeps a host to put to the home. It replaces an earlier held put of
// the same host, and goes last.
func (d *hostDirectory) hold(r *hosts.Record) error {
	d.unhold(r.ID)
	d.held.puts = append(d.held.puts, r)
	return d.saveHeld()
}

// unhold drops the held put of a host, reporting whether there was one.
func (d *hostDirectory) unhold(id string) bool {
	if i := indexRecord(d.held.puts, id); i >= 0 {
		d.held.puts = append(d.held.puts[:i], d.held.puts[i+1:]...)
		return true
	}
	return false
}

func indexRecord(list []*hosts.Record, id string) int {
	for i, r := range list {
		if r.ID == id {
			return i
		}
	}
	return -1
}

// deliver sends the held changes to the home. A change the home refuses is
// dropped with a warning. If the home stops answering, the changes not yet
// sent stay held.
func (d *hostDirectory) deliver(ctx context.Context, stderr io.Writer) error {
	if err := d.lockHeld(); err != nil {
		return err
	}
	name := d.home.Name()
	sent := 0
	var refused []string
	send := func(method string, payload any, label string) error {
		err := d.remote.rpc(ctx, method, payload, nil)
		var f *rpcFailure
		switch {
		case errors.As(err, &f):
			refused = append(refused, fmt.Sprintf("warning: %s refused the held change to %q, which is no longer held: %s\n", name, label, f.wire.Message))
		case err != nil:
			return err
		default:
			sent++
		}
		return nil
	}
	var err error
	for len(d.held.puts) > 0 && err == nil {
		r := d.held.puts[0]
		if err = send("hosts.put", map[string]any{"host": r}, r.Label); err == nil {
			d.held.puts = d.held.puts[1:]
		}
	}
	for len(d.held.removals) > 0 && err == nil {
		id := d.held.removals[0]
		if err = send("hosts.remove", map[string]string{"id": id}, id); err == nil {
			d.held.removals = d.held.removals[1:]
		}
	}
	if saveErr := d.saveHeld(); err == nil {
		err = saveErr
	}
	if stderr != nil {
		if sent > 0 {
			plural := "s"
			if sent == 1 {
				plural = ""
			}
			fmt.Fprintf(stderr, "Sent %d held change%s to %s.\n", sent, plural, name)
		}
		for _, line := range refused {
			io.WriteString(stderr, line)
		}
	}
	return err
}

// knownHost finds a host of the directory by label for -S and cp, without
// starting a server or changing anything.
func knownHost(label string) *hosts.Record {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d, err := openHosts(ctx, directoryOptions{lookup: true})
	if err != nil {
		return nil
	}
	defer d.close()
	if e := d.find(label); e != nil {
		return e.rec
	}
	return nil
}
