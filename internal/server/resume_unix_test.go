//go:build linux || ((darwin || freebsd) && cgo)

package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lockwo/openrex/internal/resume"
)

const fixtureFlag = "-test.run=^TestResumeFixture$"
const literal = "two words;$(touch executed)"

// The launched test binary is a real foreground program with a controlling
// terminal. It signs its own reports without logging or exporting the token.
func TestResumeFixture(t *testing.T) {
	if os.Getenv("OPENREX_TEST_RESUME_FIXTURE") == "" {
		return
	}
	cwd, _ := os.Getwd()
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	token := os.Getenv("OSC7577_TOKEN")
	if token == "" || token == os.Getenv("OPENREX_TEST_PARENT_TOKEN") {
		os.Exit(3)
	}
	if os.Args[len(os.Args)-1] == literal {
		if _, err := os.Stat("executed"); !os.IsNotExist(err) || os.Args[0] != filepath.Base(exe) {
			os.Exit(4)
		}
		fmt.Println("restored literal in " + cwd)
	}
	fmt.Printf("fixture ready %d\n", os.Getpid())
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		cmd := strings.TrimSpace(sc.Text())
		pid := os.Getpid()
		ts := time.Now().Unix()
		key := token
		args := []string{filepath.Base(exe), fixtureFlag, "--", literal}
		op, val, _ := strings.Cut(cmd, " ")
		switch op {
		case "other-owner":
			pid, _ = strconv.Atoi(val)
		case "wrong-image":
			args = []string{"/bin/sh", "-i"}
		case "denied-arg":
			args[len(args)-1] = "another argument"
		case "wrong-key":
			key = resume.Token()
		case "old":
			ts -= 61
		case "earlier-clear":
			ts -= 5
		case "quit":
			os.Exit(0)
		}
		var elements []string
		for _, a := range args {
			elements = append(elements, base64.StdEncoding.EncodeToString([]byte(a)))
		}
		payload := "argv=" + strings.Join(elements, ",")
		if op != "os-cwd" {
			payload += ":cwd=" + base64.StdEncoding.EncodeToString([]byte(cwd))
		}
		if op == "clear" || op == "earlier-clear" || op == "wrong-key" || op == "old" {
			payload = "clear=1"
		}
		if op == "malformed" {
			payload = "argv=////:argv=a"
		}
		body := fmt.Sprintf("pid=%d:time=%d:%s", pid, ts, payload)
		wire := fmt.Sprintf("\x1b]7577;%s:mac=%x\x1b\\", body, sha256.Sum256([]byte(body+":"+key)))
		if op == "capture" {
			_ = os.WriteFile("wire", []byte(wire), 0600)
		}
		if op == "replay" {
			b, _ := os.ReadFile("wire")
			wire = string(b)
		}
		fmt.Print(wire)
		fmt.Println("processed:" + cmd)
	}
	os.Exit(0)
}

type resumeFixture struct {
	t      *testing.T
	term   *terminal
	offset int64
}

func (f *resumeFixture) until(marker string) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var out bytes.Buffer
	for ctx.Err() == nil {
		r, err := f.term.output(ctx, f.offset, true)
		if err != nil {
			break
		}
		out.Write(r.Data)
		f.offset = r.Next
		if strings.Contains(out.String(), marker) {
			return
		}
		if r.ExitCode != nil {
			break
		}
	}
	// Do not log the terminal stream or any command arguments.
	f.t.Fatalf("missing fixture marker %q", marker)
}
func (f *resumeFixture) send(cmd string) {
	f.t.Helper()
	if err := f.term.send([]byte(cmd + "\n")); err != nil {
		f.t.Fatal(err)
	}
	f.until("processed:" + cmd)
}

func TestSecureProgramResume(t *testing.T) {
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		t.Skip("elevated terminals deliberately cannot resume")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "rex"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", base)
	t.Setenv("XDG_CONFIG_HOME", base)
	t.Setenv("OPENREX_TEST_RESUME_FIXTURE", "1")
	inherited := resume.Token()
	t.Setenv("OSC7577_TOKEN", inherited)
	t.Setenv("OPENREX_TEST_PARENT_TOKEN", inherited)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Dir(exe)+string(os.PathListSeparator)+os.Getenv("PATH"))
	state, cwd := filepath.Join(base, "state"), filepath.Join(base, "cwd")
	if err = os.Mkdir(cwd, 0700); err != nil {
		t.Fatal(err)
	}
	initLua := filepath.Join(base, "rex", "init.lua")
	trust := func(rule bool) {
		t.Helper()
		src := "rex.set(\"resume.defaults\", false)\n"
		if rule {
			src += fmt.Sprintf("rex.set(\"resume.trust.fixture\", { command = { %q, %q, \"--\", %q } })\n", filepath.Base(exe), fixtureFlag, literal)
		}
		if err := os.WriteFile(initLua, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reopen := func() *Server {
		t.Helper()
		s, err := OpenConfig(state, initLua)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	trust(false)
	s := reopen()
	create := func() (ids, *resumeFixture) {
		t.Helper()
		id, err := s.create("sessions", launch{Argv: []string{exe, fixtureFlag, "--", "initial"}, CWD: cwd})
		if err != nil {
			t.Fatal(err)
		}
		f := &resumeFixture{t: t, term: s.live[id.Block]}
		f.until("fixture ready ")
		return id, f
	}
	id, f := create()
	records := func(term *terminal) string {
		var out []string
		for _, r := range term.resume.Records() {
			v := r.Reason
			if r.Trusted {
				v = "trusted:" + r.Rule
			}
			out = append(out, v)
		}
		return strings.Join(out, ",")
	}
	expect := func(term *terminal, want string) {
		t.Helper()
		if got := records(term); got != want {
			t.Fatalf("records %q, want %q", got, want)
		}
	}
	f.send("set")
	expect(f.term, "no_rule") // nothing is trusted without a rule
	trust(true)
	s.reloadConfig()
	expect(f.term, "trusted:fixture")
	for _, cmd := range []string{"old", "earlier-clear", "wrong-key"} {
		f.send(cmd) // ignored: no change
		expect(f.term, "trusted:fixture")
	}
	f.send("clear")
	expect(f.term, "")
	for _, cmd := range []string{"denied-arg", "malformed", "wrong-image"} {
		f.send("set")
		expect(f.term, "trusted:fixture")
		f.send(cmd)
		if cmd == "malformed" {
			expect(f.term, "") // a rejected report removes the owner's records
		} else {
			expect(f.term, map[string]string{"denied-arg": "no_rule", "wrong-image": "no_rule"}[cmd])
		}
	}
	f.send("set")
	_, g := create()
	g.send("other-owner " + strconv.Itoa(f.term.cmd.Process.Pid))
	expect(g.term, "") // a report for a process in another terminal
	s.Close()
	s = reopen()
	restored := &resumeFixture{t: t, term: s.live[id.Block]}
	restored.until("restored literal in " + cwd)
	// A program that didn't report again is not resumed a second time.
	s.Close()
	s = reopen()
	shell := &resumeFixture{t: t, term: s.live[id.Block]}
	if err = shell.term.send([]byte("printf 'one-shot:%d\\n' 7577\n")); err != nil {
		t.Fatal(err)
	}
	shell.until("one-shot:7577")
	// Removing the rule before a restart starts only a shell.
	last, live := create()
	live.send("set")
	s.Close()
	trust(false)
	s = reopen()
	fallback := &resumeFixture{t: t, term: s.live[last.Block]}
	if err = fallback.term.send([]byte("printf 'revoked:%d\\n' 7577\n")); err != nil {
		t.Fatal(err)
	}
	fallback.until("revoked:7577")
}

func TestBellAndReportedPWDEvents(t *testing.T) {
	var got []string
	p := titleParser{emit: func(kind string, data any) {
		if kind == "terminal.pwd_changed" {
			kind += ":" + data.(pwdEvent).PWD
		}
		got = append(got, kind)
	}}
	for _, b := range []byte("\a\x1b]2;title\a\x1b]7;file:///one\a\x1b]7;file:///one\x1b\\\x1bPignored\a\x1b\\\x1bc\a") {
		p.feed([]byte{b})
	}
	if strings.Join(got, ",") != "terminal.bell,terminal.title_changed,terminal.pwd_changed:file:///one,terminal.bell" {
		t.Fatal(got)
	}
}
