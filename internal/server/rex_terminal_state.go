package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/lockwo/openrex/internal/procinfo"
	"github.com/lockwo/openrex/internal/resume"
	"github.com/lockwo/openrex/internal/rextypes/term"
	rterminal "github.com/lockwo/openrex/internal/rextypes/terminal"
	"github.com/lockwo/openrex/internal/server/ghosttyvt"
	"github.com/lockwo/openrex/internal/status"
)

// The terminal block methods that read or change the terminal's state
// beyond its text: clear, reset, modes, input_mode, set_theme, list_dir,
// ports, program_status and program_resume_records. Rex ignores arguments
// these methods do not take.

// decodeBlockArgs decodes the arguments of a method that takes optional
// ones, reporting a bad one as Rex does.
// inject adds bytes to the terminal's output as if its program had
// written them, so every client and the server's own screen apply them.
// A program's unfinished escape sequence is cut off first. The caller
// holds t.mu.
func (t *terminal) inject(b []byte) error {
	if err := t.dataEnsure(); err != nil {
		return err
	}
	if _, ground, err := t.data.vt.Ground(nil); err == nil && !ground {
		b = append([]byte{0x18}, b...)
	}
	t.dataWrite(b)
	t.appendOutput(b)
	t.titles.feed(b)
	t.wake()
	return t.data.err
}

// rexClear clears the screen and scrollback and keeps the cursor's line,
// which scrolls to the top. A full-screen program's screen is left alone.
func (t *terminal) rexClear() (any, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.dataEnsure(); err != nil {
		return nil, err
	}
	if alt, err := t.data.vt.AltScreen(); err != nil || alt {
		return struct{}{}, err
	}
	row, err := t.data.vt.CursorRow()
	if err != nil {
		return nil, err
	}
	seq := "\x1b[3J"
	if row > 0 {
		seq = fmt.Sprintf("\x1b[%dS\x1b[%dA\x1b[3J", row, row)
	}
	return struct{}{}, t.inject([]byte(seq))
}

// rexReset returns the terminal to its starting state. The size and the
// default colors set_theme chose stay.
func (t *terminal) rexReset() (any, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.inject([]byte("\x1bc\x1b[3J")); err != nil {
		return nil, err
	}
	return struct{}{}, nil
}

// terminalMode is a mode Ghostty tracks, in Ghostty's order and naming.
type terminalMode struct {
	name   string
	number uint16
	ansi   bool
	on     bool // in a new terminal
}

var terminalModes = []terminalMode{
	{"disable_keyboard", 2, true, false}, {"insert", 4, true, false}, {"send_receive_mode", 12, true, true}, {"linefeed", 20, true, false},
	{"cursor_keys", 1, false, false}, {"132_column", 3, false, false}, {"slow_scroll", 4, false, false}, {"reverse_colors", 5, false, false},
	{"origin", 6, false, false}, {"wraparound", 7, false, true}, {"autorepeat", 8, false, false}, {"mouse_event_x10", 9, false, false},
	{"cursor_blinking", 12, false, false}, {"cursor_visible", 25, false, true}, {"enable_mode_3", 40, false, false}, {"reverse_wrap", 45, false, false},
	{"alt_screen_legacy", 47, false, false}, {"keypad_keys", 66, false, false}, {"backarrow_key_mode", 67, false, false}, {"enable_left_and_right_margin", 69, false, false},
	{"mouse_event_normal", 1000, false, false}, {"mouse_event_button", 1002, false, false}, {"mouse_event_any", 1003, false, false}, {"focus_event", 1004, false, false},
	{"mouse_format_utf8", 1005, false, false}, {"mouse_format_sgr", 1006, false, false}, {"mouse_alternate_scroll", 1007, false, true}, {"mouse_format_urxvt", 1015, false, false},
	{"mouse_format_sgr_pixels", 1016, false, false}, {"ignore_keypad_with_numlock", 1035, false, true}, {"alt_esc_prefix", 1036, false, true}, {"alt_sends_escape", 1039, false, false},
	{"reverse_wrap_extended", 1045, false, false}, {"alt_screen", 1047, false, false}, {"save_cursor", 1048, false, false}, {"alt_screen_save_cursor_clear_enter", 1049, false, false},
	{"bracketed_paste", 2004, false, false}, {"synchronized_output", 2026, false, false}, {"grapheme_cluster", 2027, false, true}, {"report_color_scheme", 2031, false, false},
	{"report_visibility", 2033, false, false}, {"in_band_size_reports", 2048, false, false}, {"kitty_paste_events", 5522, false, false},
}

type modeEntry struct {
	Name    string `json:"name"`
	Number  uint16 `json:"number"`
	ANSI    bool   `json:"ansi,omitempty"`
	Set     bool   `json:"set"`
	Default bool   `json:"default,omitempty"`
}

func (t *terminal) rexModes() (any, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.dataEnsure(); err != nil {
		return nil, err
	}
	screen := "primary"
	if alt, err := t.data.vt.AltScreen(); err != nil {
		return nil, err
	} else if alt {
		screen = "alternate"
	}
	modes := make([]modeEntry, 0, len(terminalModes))
	for _, m := range terminalModes {
		set, err := t.data.vt.Mode(m.number, m.ansi)
		if err != nil {
			return nil, err
		}
		modes = append(modes, modeEntry{m.name, m.number, m.ansi, set, m.on})
	}
	return struct {
		Screen string      `json:"screen"`
		Modes  []modeEntry `json:"modes"`
	}{screen, modes}, nil
}

// terminalTheme is what set_theme asked for. Nil colors use the built-in
// ones.
type terminalTheme struct {
	fg, bg, cursor *[3]byte
	palette        map[int][3]byte
	scheme         string
}

func parseHexColor(what, s string) (*[3]byte, error) {
	if s == "" {
		return nil, nil
	}
	h := strings.TrimPrefix(s, "#")
	if len(h) != 6 {
		return nil, fmt.Errorf("%s color %q must be #RRGGBB or RRGGBB", what, s)
	}
	n, err := strconv.ParseUint(h, 16, 32)
	if err != nil {
		return nil, fmt.Errorf("%s color %q must be #RRGGBB or RRGGBB", what, s)
	}
	return &[3]byte{byte(n >> 16), byte(n >> 8), byte(n)}, nil
}

// themeOf checks a theme's colors as Rex does wherever it sets one. A
// scheme other than light or dark leaves it to the background.
func themeOf(p *term.DefaultColors) (*terminalTheme, error) {
	th := &terminalTheme{}
	if p.Scheme == "light" || p.Scheme == "dark" {
		th.scheme = p.Scheme
	}
	var err error
	if th.fg, err = parseHexColor("foreground", p.Foreground); err != nil {
		return nil, err
	}
	if th.bg, err = parseHexColor("background", p.Background); err != nil {
		return nil, err
	}
	if th.cursor, err = parseHexColor("cursor", p.Cursor); err != nil {
		return nil, err
	}
	for _, e := range p.Palette {
		k, v, ok := strings.Cut(e, "=")
		if !ok {
			return nil, fmt.Errorf("palette entry %q must use index=color", e)
		}
		i, err := strconv.Atoi(k)
		if err != nil || i < 0 || i > 255 {
			return nil, fmt.Errorf("palette index %q must be 0-255", k)
		}
		c, err := parseHexColor("palette", v)
		if err != nil {
			return nil, err
		}
		if c == nil {
			return nil, fmt.Errorf("palette color %q must be #RRGGBB or RRGGBB", v)
		}
		if th.palette == nil {
			th.palette = map[int][3]byte{}
		}
		th.palette[i] = *c
	}
	return th, nil
}

// parseTheme reads set_theme's arguments, which must name a known scheme.
func parseTheme(raw json.RawMessage) (*terminalTheme, error) {
	var p term.DefaultColors
	if err := rexBlockArgs(terminalCreator, "set_theme", raw, &p); err != nil {
		return nil, err
	}
	th, err := themeOf(&p)
	if err != nil {
		return nil, &fault{400, "input: validating: " + err.Error()}
	}
	if p.Scheme != "" && p.Scheme != "light" && p.Scheme != "dark" {
		return nil, &fault{400, fmt.Sprintf("input: validating: scheme %q must be \"light\" or \"dark\"", p.Scheme)}
	}
	return th, nil
}

// apply gives the server's screen the theme's default colors and scheme.
func (th *terminalTheme) apply(vt *ghosttyvt.Terminal) error {
	vt.SetColorScheme(th.light())
	if th == nil {
		th = &terminalTheme{}
	}
	for opt, c := range map[uint64]*[3]byte{ghosttyvt.OptionForeground: th.fg, ghosttyvt.OptionBackground: th.bg, ghosttyvt.OptionCursor: th.cursor} {
		if err := vt.SetColor(opt, c); err != nil {
			return err
		}
	}
	if len(th.palette) == 0 {
		return vt.SetPalette(nil)
	}
	p, err := vt.DefaultPalette()
	if err != nil {
		return err
	}
	for i, c := range th.palette {
		p[i] = c
	}
	return vt.SetPalette(&p)
}

// rexSetTheme applies a theme at once when the caller owns the block or no
// client does. Otherwise it waits until the caller owns the block.
func (t *terminal) rexSetTheme(ctx context.Context, raw json.RawMessage) (any, error) {
	th, err := parseTheme(raw)
	if err != nil {
		return nil, err
	}
	caller, _ := ctx.Value(dataClientKey{}).(string)
	if caller == "" {
		caller = httpCaller(ctx)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if caller != "" {
		if t.themes == nil {
			t.themes = map[string]*terminalTheme{}
		}
		t.themes[caller] = th
	}
	if t.owner != "" && t.owner != caller {
		return struct{}{}, nil
	}
	return struct{}{}, t.useThemeLocked(th)
}

func (t *terminal) useThemeLocked(th *terminalTheme) error {
	before := t.schemeReport()
	t.theme = th
	if err := t.dataEnsure(); err != nil {
		return err
	}
	if err := th.apply(t.data.vt); err != nil {
		return err
	}
	// A program that turned on mode 2031 hears when the scheme changes.
	if on, _ := t.data.vt.Mode(2031, false); on && t.schemeReport() != before {
		t.reply([]byte(t.schemeReport()))
	}
	return nil
}

// light reports whether the theme is light: set_theme's scheme, or else
// whether the background is bright. No theme is dark.
func (th *terminalTheme) light() bool {
	switch {
	case th == nil:
		return false
	case th.scheme != "":
		return th.scheme == "light"
	case th.bg != nil:
		return 299*int(th.bg[0])+587*int(th.bg[1])+114*int(th.bg[2]) > 127500
	}
	return false
}

// schemeReport is the color scheme report a program that asked hears. The
// server's screen answers queries itself. The caller holds t.mu.
func (t *terminal) schemeReport() string {
	if t.theme.light() {
		return "\x1b[?997;2n"
	}
	return "\x1b[?997;1n"
}

type statusOwner struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
}

// statusRecord is a program status record as Rex reports it.
type statusRecord struct {
	ID           string       `json:"id,omitempty"`
	State        string       `json:"state"`
	Kind         string       `json:"kind,omitempty"`
	Progress     *int         `json:"progress,omitempty"`
	App          string       `json:"app,omitempty"`
	EffectiveApp string       `json:"effective_app,omitempty"`
	Title        string       `json:"title,omitempty"`
	Msg          string       `json:"msg,omitempty"`
	UpdatedAt    time.Time    `json:"updated_at"`
	Owner        *statusOwner `json:"owner,omitempty"`
}

// statusRecords describes records sorted by ID, giving each the app of
// its nearest ancestor that names one.
func statusRecords(all []status.Record) []statusRecord {
	apps := make(map[string]string, len(all))
	for _, r := range all {
		apps[r.ID] = r.App
	}
	out := make([]statusRecord, 0, len(all))
	for _, r := range all {
		v := statusRecord{ID: r.ID, State: r.State, Kind: r.Kind, Progress: r.Progress, App: r.App, Title: r.Title, Msg: r.Msg, UpdatedAt: r.Updated}
		for id := r.ID; ; {
			if v.EffectiveApp = apps[id]; v.EffectiveApp != "" || id == "" {
				break
			}
			if n := strings.LastIndexByte(id, '/'); n >= 0 {
				id = id[:n]
			} else {
				id = ""
			}
		}
		if r.OwnerPID > 0 {
			v.Owner = &statusOwner{r.OwnerPID, r.OwnerName}
		}
		out = append(out, v)
	}
	return out
}

func (t *terminal) rexProgramStatus() any {
	t.mu.Lock()
	all := t.tracker.Records()
	t.mu.Unlock()
	return map[string]any{"records": statusRecords(all)}
}

// resumeRecord is a Program Resume record as Rex reports it. The event
// leaves out its commands, which can hold secrets.
type resumeRecord struct {
	Owner      statusOwner `json:"owner"`
	Program    string      `json:"program"`
	CWD        string      `json:"cwd,omitempty"`
	ReportedAt time.Time   `json:"reported_at"`
	Source     string      `json:"source,omitempty"`
	Chosen     bool        `json:"chosen,omitempty"`
	Trusted    bool        `json:"trusted,omitempty"`
	Rule       string      `json:"rule,omitempty"`
	Reason     string      `json:"untrusted_reason,omitempty"`
	Command    []string    `json:"command,omitempty"`
	Reported   []string    `json:"reported_command,omitempty"`
	Env        []string    `json:"env,omitempty"`
}

func resumeRecords(list []resume.Record, commands bool) []resumeRecord {
	out := make([]resumeRecord, 0, len(list))
	for _, r := range list {
		v := resumeRecord{Owner: statusOwner{r.PID, r.Name}, Program: r.Program, CWD: r.CWD, ReportedAt: r.ReportedAt, Source: r.Source, Chosen: r.Chosen, Trusted: r.Trusted, Rule: r.Rule, Reason: r.Reason}
		if commands {
			v.Command, v.Reported, v.Env = r.Command, r.Reported, r.Env
		}
		out = append(out, v)
	}
	return out
}

func (t *terminal) rexResumeRecords() any {
	return map[string]any{"records": resumeRecords(t.resume.Records(), true)}
}

// resumeChanged sends program_resume_changed. The pane calls it.
func (t *terminal) resumeChanged(reason string, records []resume.Record) {
	t.emitLocked("terminal.program_resume_changed", struct {
		Records []resumeRecord `json:"records"`
		Reason  string         `json:"reason"`
	}{resumeRecords(records, false), reason})
}

// terminalHome is the home directory of the terminal's program.
func (t *terminal) terminalHome() string {
	for _, env := range t.cmd.Env {
		if dir, ok := strings.CutPrefix(env, "HOME="); ok {
			return dir
		}
	}
	return ""
}

type dirEntry struct {
	Name    string `json:"name"`
	Symlink bool   `json:"symlink,omitempty"`
	File    bool   `json:"file,omitempty"`
}

// listDirLimit is how many entries list_dir returns when not told.
const listDirLimit = 2000

func (t *terminal) rexListDir(raw json.RawMessage) (any, error) {
	var p rterminal.ListDirReq
	if err := rexBlockArgs(terminalCreator, "list_dir", raw, &p); err != nil {
		return nil, err
	}
	if p.Limit <= 0 {
		p.Limit = listDirLimit
	}
	home := t.terminalHome()
	dir := t.workingDir()
	path := dir
	switch {
	case p.Path == "":
	case p.Path == "~" && home != "":
		path = home
	case strings.HasPrefix(p.Path, "~/") && home != "":
		path = filepath.Join(home, p.Path[2:])
	default:
		path = downloadPath(p.Path, dir)
	}
	path = filepath.Clean(path)
	out := struct {
		Path      string     `json:"path"`
		Home      string     `json:"home"`
		Status    string     `json:"status"`
		Entries   []dirEntry `json:"entries"`
		Truncated bool       `json:"truncated"`
	}{Path: path, Home: home, Status: "ok", Entries: []dirEntry{}}
	f, err := os.Open(path)
	if err == nil {
		var fi os.FileInfo
		if fi, err = f.Stat(); err == nil && !fi.IsDir() {
			err = syscall.ENOTDIR
		}
	}
	if err != nil {
		if f != nil {
			f.Close()
		}
		switch {
		case errors.Is(err, fs.ErrNotExist):
			out.Status = "missing"
		case errors.Is(err, syscall.ENOTDIR):
			out.Status = "not_dir"
		default:
			out.Status = "denied"
		}
		return out, nil
	}
	defer f.Close()
	prefix := strings.ToLower(p.Prefix)
	for {
		ents, err := f.ReadDir(256)
		for _, e := range ents {
			if prefix != "" && !strings.HasPrefix(strings.ToLower(e.Name()), prefix) {
				continue
			}
			d := dirEntry{Name: e.Name()}
			isDir := e.IsDir()
			if e.Type()&fs.ModeSymlink != 0 {
				target, err := os.Stat(filepath.Join(path, e.Name()))
				if err != nil {
					continue
				}
				d.Symlink, isDir = true, target.IsDir()
			}
			if !isDir {
				if !p.Files {
					continue
				}
				d.File = true
			}
			if len(out.Entries) == p.Limit {
				out.Truncated = true
				return out, nil
			}
			out.Entries = append(out.Entries, d)
		}
		if err != nil {
			if err != io.EOF {
				out.Status = "denied"
				out.Entries = []dirEntry{}
			}
			return out, nil
		}
	}
}

// portSeen keys when the server first saw a process hold an address.
type portSeen struct {
	addr netip.Addr
	port uint16
	pid  int
}

type portEntry struct {
	Port      uint16    `json:"port"`
	Address   string    `json:"address"`
	Protocol  string    `json:"protocol"`
	FirstSeen time.Time `json:"first_seen_at"`
	PID       int       `json:"pid,omitempty"`
}

type portsReply struct {
	Status    string             `json:"status"`
	Ports     []portEntry        `json:"ports"`
	Processes []procinfo.Process `json:"processes"`
}

// rexPorts scans the terminal's listening ports, as the ports method does.
func (t *terminal) rexPorts() portsReply {
	return t.portsReply(procinfo.Scan(t.leader()))
}

// portsReply describes the listening ports a scan found. A process is
// described when its first port is found, and keeps that description.
func (t *terminal) portsReply(scan procinfo.Listeners) portsReply {
	out := portsReply{Status: "ok", Ports: []portEntry{}, Processes: []procinfo.Process{}}
	switch {
	case !scan.Supported:
		out.Status = "unsupported"
		return out
	case scan.Partial:
		out.Status = "partial"
	}
	t.mu.Lock()
	known := t.portProcs
	t.mu.Unlock()
	procs := make(map[int]procinfo.Process, len(scan.Sockets))
	for _, s := range scan.Sockets {
		if _, ok := procs[s.PID]; ok {
			continue
		}
		if p, ok := known[s.PID]; ok {
			procs[s.PID] = p
		} else {
			procs[s.PID] = procinfo.Describe(s.PID)
		}
	}
	now := time.Now()
	t.mu.Lock()
	seen := make(map[portSeen]time.Time, len(scan.Sockets))
	for _, s := range scan.Sockets {
		k := portSeen{s.Addr, s.Port, s.PID}
		at, ok := t.ports[k]
		if !ok {
			at = now
		}
		seen[k] = at
	}
	t.ports, t.portProcs = seen, procs
	t.mu.Unlock()
	described := map[int]bool{}
	for _, s := range scan.Sockets {
		k := portSeen{s.Addr, s.Port, s.PID}
		// One entry for each address and port: the first started process
		// of several that share a socket names it.
		if n := len(out.Ports); n > 0 && out.Ports[n-1].Port == s.Port && out.Ports[n-1].Address == s.Addr.String() {
			continue
		}
		out.Ports = append(out.Ports, portEntry{s.Port, s.Addr.String(), "tcp", seen[k], s.PID})
		if !described[s.PID] {
			described[s.PID] = true
			out.Processes = append(out.Processes, procs[s.PID])
		}
	}
	slices.SortFunc(out.Processes, func(a, b procinfo.Process) int { return a.PID - b.PID })
	return out
}
