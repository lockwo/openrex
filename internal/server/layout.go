package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/lockwo/openrex/internal/resume"
	"github.com/lockwo/openrex/internal/rextypes/term"
)

type sessionHead struct {
	ID    string `json:"session_id"`
	Label string `json:"label"`
}
type windowHead struct {
	ID    string `json:"window_id"`
	Label string `json:"label"`
}
type block struct {
	ID        string `json:"block_id"`
	Label     string `json:"label"`
	Direction string `json:"direction"`
	CWD       string `json:"cwd"`
	// Exit keeps the creation's exit options, so a restored terminal closes
	// (or stays open) the way its original would have.
	Exit *exitOptions `json:"exit,omitempty"`
	// Shell, Login, Env and Theme are the creation's options a restart
	// keeps: Rex restores a terminal from its options without the command.
	Shell string              `json:"shell,omitempty"`
	Login *bool               `json:"login,omitempty"`
	Env   map[string]*string  `json:"env,omitempty"`
	Theme *term.DefaultColors `json:"theme,omitempty"`
	// Columns and Rows are the terminal's size when the layout was last
	// saved, which a restored terminal starts at.
	Columns int `json:"columns,omitempty"`
	Rows    int `json:"rows,omitempty"`
	// Flavor is a non-terminal block's flavor, empty for a terminal. Such
	// a block runs in the server (rex_aux.go) and restores from Options.
	Flavor  string          `json:"flavor,omitempty"`
	Options json.RawMessage `json:"options,omitempty"`
}

// flavor is the block's flavor as Rex reports it.
func (b *block) flavor() string {
	if b.Flavor == "" {
		return "com.superlogical.terminal.shell"
	}
	return b.Flavor
}

// creator names the block creator that made the block.
func (b *block) creator() string {
	f := b.flavor()
	return f[:strings.LastIndex(f, ".")]
}

// restart is how a restored terminal starts, and whether a quick success
// holds it open. The options were valid when the block was created.
func (b *block) restart() (launch, bool) {
	argv, program, shell, viaLogin, _ := ShellOptions{Shell: b.Shell, Login: b.Login, vars: b.Env}.start()
	return launch{Argv: argv, program: program, Shell: shell, Env: b.Env, size: b.size(), theme: b.theme()}, viaLogin || len(argv) == 0
}

// theme is the theme a restored terminal starts with: its creation's.
func (b *block) theme() *terminalTheme {
	if b.Theme == nil {
		return nil
	}
	th, _ := themeOf(b.Theme)
	return th
}

// size is the size a restored terminal starts at.
func (b *block) size() termSize {
	if z := (termSize{cols: b.Columns, rows: b.Rows}); z.fits() {
		return z
	}
	return termSize{}
}

// spawnRestart starts the restored terminal's shell.
func (b *block) spawnRestart(id ids, rz resumer) (*terminal, error) {
	l, _ := b.restart()
	return spawnLaunch(id, l, b.CWD, rz)
}

type session struct {
	sessionHead
	// Seq orders sessions by creation, which target completion uses; zero for
	// layouts saved before it existed, where list order stands in. It is part
	// of the saved layout, not of the session head clients see.
	Seq int64 `json:"seq,omitempty"`
	// DefaultLabel is drawn at creation. An empty rename restores it.
	DefaultLabel string   `json:"default_label,omitempty"`
	Windows      []window `json:"windows"`
	Revision     int64    `json:"revision,omitempty"`
	ActiveWindow string   `json:"active_window_id,omitempty"`
	// Detached blocks keep running outside every window, so session.view
	// omits them. Their Direction is empty.
	Detached []block `json:"detached_blocks,omitempty"`
}
type window struct {
	windowHead
	// Every block of the window: the tiled layout's leaves, then each
	// floating layer's, back to front.
	Blocks []block `json:"blocks"`
	// The tiled layout. It is nil after its last block left while floating
	// layers keep the window open.
	Layout *pane `json:"layout"`
	// Floating layers, back to front.
	Layers []layer `json:"layers,omitempty"`
	Focus  string  `json:"focused_block_id,omitempty"`
	// The zoomed block of the tiled layout. Focus is on it or in a floating
	// layer: focusing another tiled block ends it. Set focus only through
	// setFocus.
	TiledZoom string `json:"tiled_zoomed_block_id,omitempty"`
	// The focused block of a floating layer is zoomed until focus moves.
	FloatZoom bool `json:"floating_zoomed,omitempty"`
	// Zoomed is the tiled zoom of layouts saved before floating layers,
	// which always belonged to the focused block. Open migrates it.
	Zoomed bool `json:"zoomed,omitempty"`
	// Blocks of this window, most recently focused first.
	History []string `json:"focus_history,omitempty"`
}

// Immutable split tree. The block list mirrors a depth-first leaf walk for
// clients that only navigate linearly.
type pane struct {
	BlockID   string  `json:"block_id,omitempty"`
	Direction string  `json:"direction,omitempty"`
	SplitID   string  `json:"split_id,omitempty"`
	Ratio     float64 `json:"ratio,omitempty"`
	First     *pane   `json:"first,omitempty"`
	Second    *pane   `json:"second,omitempty"`
}

func (p *pane) replace(id string, next *pane) *pane {
	if p.BlockID != "" {
		if p.BlockID == id {
			return next
		}
		return p
	}
	if left := p.First.replace(id, next); left != p.First {
		if left == nil {
			return p.Second
		}
		q := *p
		q.First = left
		return &q
	}
	if right := p.Second.replace(id, next); right != p.Second {
		if right == nil {
			return p.First
		}
		q := *p
		q.Second = right
		return &q
	}
	return p
}
func (p *pane) matches(blocks []block, i *int) bool {
	if p == nil {
		return false
	}
	if p.BlockID != "" {
		if p.First != nil || p.Second != nil || p.Direction != "" || p.SplitID != "" || p.Ratio != 0 || *i >= len(blocks) || blocks[*i].ID != p.BlockID {
			return false
		}
		(*i)++
		return true
	}
	return (p.Direction == "right" || p.Direction == "below") && p.Ratio >= 0 && p.Ratio < 1 && p.First.matches(blocks, i) && p.Second.matches(blocks, i)
}

// Saved layouts predating Rex control have no split IDs. A split's right
// subtree starts at a unique leaf, so its ID is repeatable across restores.
func (p *pane) restoreSplitIDs() string {
	if p.BlockID != "" {
		return p.BlockID
	}
	left, right := p.First.restoreSplitIDs(), p.Second.restoreSplitIDs()
	if p.SplitID == "" {
		p.SplitID = "split:" + strings.TrimPrefix(right, "block:")
	}
	return left
}

// The layout never contains a command. Authenticated resume snapshots are
// private, one-shot files, revalidated against a separate user policy.
type layout struct {
	Version  int       `json:"version"`
	Sessions []session `json:"sessions"`
	// Tunnels holds the tunnel blocks of layouts saved before non-terminal
	// blocks joined the session tree. Open moves them there.
	Tunnels []savedTunnel `json:"tunnels,omitempty"`
}

// Rex IDs are UUIDv7, so sorting by ID (as session.list_blocks does) lists
// objects in creation order.
func newID(prefix string) string {
	return prefix + ":" + uuid.Must(uuid.NewV7()).String()
}

func decodeJSON(r io.Reader, dst any) error {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if err := d.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("expected a single JSON value")
	}
	return nil
}

func (l layout) validate() error {
	if l.Version != 1 || l.Sessions == nil {
		return errors.New("invalid saved layout or unsupported layout version")
	}
	seen := make(map[string]bool)
	unique := func(s string) bool {
		if s == "" || seen[s] {
			return false
		}
		seen[s] = true
		return true
	}
	for _, s := range l.Sessions {
		if !unique(s.ID) || s.Windows == nil || s.Revision < 0 {
			return errors.New("invalid saved session")
		}
		for _, w := range s.Windows {
			if !unique(w.ID) || len(w.Blocks) == 0 || w.Layout == nil && len(w.Layers) == 0 {
				return errors.New("invalid saved window")
			}
			// Each layer's leaves follow the previous layer's, its first
			// leaf as the root.
			n, roots := 0, map[int]bool{}
			if w.Layout != nil {
				roots[0] = true
				if !w.Layout.matches(w.Blocks, &n) {
					return errors.New("invalid saved split tree")
				}
			}
			for _, fl := range w.Layers {
				roots[n] = true
				if !unique(fl.ID) || !strings.HasPrefix(fl.ID, "layer:") || !fl.Bounds.valid() || !fl.Layout.matches(w.Blocks, &n) {
					return errors.New("invalid saved floating layer")
				}
			}
			if n != len(w.Blocks) {
				return errors.New("invalid saved split tree")
			}
			for k, b := range w.Blocks {
				if !unique(b.ID) || b.Flavor == "" && !filepath.IsAbs(b.CWD) || (roots[k] && b.Direction != "root") || (!roots[k] && b.Direction != "right" && b.Direction != "below") {
					return errors.New("invalid saved block")
				}
			}
		}
		for _, b := range s.Detached {
			if !unique(b.ID) || b.Flavor == "" && !filepath.IsAbs(b.CWD) || b.Direction != "" {
				return errors.New("invalid saved detached block")
			}
		}
	}
	return nil
}

func Open(dir string) (*Server, error) {
	return OpenConfig(dir, "")
}

// OpenConfig restores the sessions saved in dir. A configPath loads init.lua
// first, since its trust rules decide which saved programs resume.
func OpenConfig(dir, configPath string) (*Server, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	s := New()
	s.resume = resume.NewStore(dir)
	sweepResumeJobs(filepath.Join(dir, "resume-jobs"))
	if configPath != "" {
		s.UseConfig(configPath)
	}
	s.path = filepath.Join(dir, "layout.json")
	go s.recordDirsPeriodically()
	go s.snapshotResumePeriodically()
	f, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var l layout
	if err := decodeJSON(f, &l); err != nil {
		return nil, fmt.Errorf("saved layout: %w", err)
	}
	for _, t := range l.Tunnels {
		if i := l.findSession(t.Session); i >= 0 && strings.HasPrefix(t.ID, "block:") {
			l.Sessions[i].Detached = append(l.Sessions[i].Detached, block{ID: t.ID, Label: t.Label, Flavor: t.Flavor, Options: t.Options})
		}
	}
	l.Tunnels = nil
	if err := l.validate(); err != nil {
		return nil, err
	}
	// Non-terminal blocks that can't start again are lost, as in Rex.
	var lost []string
	restore := func(id ids, b *block) error {
		if b.Flavor != "" {
			if err := s.restoreAuxLocked(id.Session, *b); err != nil {
				log.Printf("a saved block could not be restored and is lost: %s: %v", b.ID, err)
				lost = append(lost, b.ID)
			}
			return nil
		}
		b.CWD = terminalDir(b.CWD)
		t, err := s.restoreTerminal(id, b)
		if err != nil {
			return fmt.Errorf("restoring block %s: %w", b.ID, err)
		}
		s.live[b.ID] = t
		// The exit options apply as they did when the block was created.
		_, holdQuickSuccess := b.restart()
		s.supervise(id, t, b.Exit.policy(holdQuickSuccess))
		return nil
	}
	// A restored program can exit before the loop ends. Its close waits for
	// the published tree.
	s.mu.Lock()
	err = func() error {
		for i := range l.Sessions {
			sess := &l.Sessions[i]
			for j := range sess.Windows {
				win := &sess.Windows[j]
				if win.Layout != nil {
					win.Layout.restoreSplitIDs()
				}
				for _, fl := range win.Layers {
					fl.Layout.restoreSplitIDs()
				}
				win.History = slices.DeleteFunc(win.History, func(id string) bool { return !win.contains(id) })
				if win.Zoomed {
					win.TiledZoom, win.Zoomed = win.Focus, false
				}
				win.fixZoom()
				for k := range win.Blocks {
					if err := restore(ids{sess.ID, win.ID, win.Blocks[k].ID}, &win.Blocks[k]); err != nil {
						return err
					}
				}
			}
			for k := range sess.Detached {
				if err := restore(ids{sess.ID, "", sess.Detached[k].ID}, &sess.Detached[k]); err != nil {
					return err
				}
			}
			for _, id := range lost {
				if j := sess.placedWindow(id); j >= 0 {
					sess.takeBlock(j, id, recentFocus)
				} else {
					sess.Detached = slices.DeleteFunc(sess.Detached, func(b block) bool { return b.ID == id })
				}
			}
			lost = lost[:0]
		}
		s.tree = l
		return nil
	}()
	s.mu.Unlock()
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Server) save(l layout) error {
	if s.path == "" {
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".layout-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(l); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), s.path)
}

// Clone only the affected branch. The old tree remains valid until the new
// snapshot has reached disk. An I/O failure leaves the published tree intact.
func (l layout) branch(i, j int) layout {
	l.Sessions = slices.Clone(l.Sessions)
	if i >= 0 {
		s := &l.Sessions[i]
		s.Windows = slices.Clone(s.Windows)
		if j >= 0 {
			s.Windows[j].Blocks = slices.Clone(s.Windows[j].Blocks)
		}
	}
	return l
}
func (l layout) findSession(id string) int {
	return slices.IndexFunc(l.Sessions, func(s session) bool { return s.ID == id })
}
func (l layout) findBlock(id string) (int, int, int) {
	for i, s := range l.Sessions {
		for j, w := range s.Windows {
			for k, b := range w.Blocks {
				if b.ID == id {
					return i, j, k
				}
			}
		}
	}
	return -1, -1, -1
}
