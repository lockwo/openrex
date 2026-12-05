// Package sshaskpass carries OpenSSH's questions back to the terminal of
// the client that launched it. Answers travel over a private local socket,
// never through command arguments, files or diagnostic output.
package sshaskpass

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/muesli/cancelreader"
	"golang.org/x/term"
)

const SocketEnv = "REX_SSH_ASKPASS_SOCKET"

type question struct {
	Prompt string `json:"prompt"`
	Kind   string `json:"kind"`
	PID    int    `json:"pid,omitempty"`
}

type response struct {
	Answer string `json:"answer,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Interactive requires both input and diagnostics to be terminals. A
// redirected command must never stop waiting for an invisible question.
func Interactive() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
}

func kindOf(hint, prompt string) string {
	if hint == "none" {
		return "message"
	}
	if hint == "confirm" || strings.Contains(prompt, "(yes/no") || strings.Contains(prompt, "Please type 'yes'") {
		return "confirm"
	}
	return "secret"
}

// Helper is called both by __internal askpass and when OpenSSH invokes the
// executable in SSH_ASKPASS directly. OpenSSH supplies just the question.
func Helper(args []string, out io.Writer) error {
	socket := os.Getenv(SocketEnv)
	if socket == "" {
		return fmt.Errorf("%s is not set, so there is no OpenRex process to ask", SocketEnv)
	}
	prompt := ""
	if len(args) > 0 {
		prompt = args[0]
	}
	q := question{Prompt: prompt, Kind: kindOf(os.Getenv("SSH_ASKPASS_PROMPT"), prompt), PID: os.Getppid()}
	c, err := net.Dial("unix", socket)
	if err != nil {
		return fmt.Errorf("connecting to the OpenRex process that asks ssh's questions: %w", err)
	}
	defer c.Close()
	if err := json.NewEncoder(c).Encode(q); err != nil {
		return fmt.Errorf("sending the question: %w", err)
	}
	var reply response
	if err := json.NewDecoder(io.LimitReader(c, 64<<10)).Decode(&reply); err != nil {
		return fmt.Errorf("reading the answer: %w", err)
	}
	if reply.Error != "" {
		return errors.New(reply.Error)
	}
	if q.Kind != "message" {
		_, err = fmt.Fprintln(out, reply.Answer)
	}
	return err
}

type rememberedAnswer struct {
	text string
	used map[int]bool
}

type Server struct {
	listener  net.Listener
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	questions sync.Mutex
	answers   map[string]rememberedAnswer
}

func Start(dir string) (*Server, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	// A private subdirectory also prevents another local user from
	// replacing the socket between listen and chmod.
	private, err := os.MkdirTemp(dir, "askpass-")
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("unix", filepath.Join(private, "s"))
	if err != nil {
		os.Remove(private)
		return nil, err
	}
	if err := os.Chmod(l.Addr().String(), 0600); err != nil {
		l.Close()
		os.RemoveAll(private)
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{listener: l, ctx: ctx, cancel: cancel, answers: make(map[string]rememberedAnswer)}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() { defer s.wg.Done(); s.handle(c) }()
		}
	}()
	return s, nil
}

func (s *Server) Env() []string {
	exe, _ := os.Executable()
	return []string{"SSH_ASKPASS=" + exe, "SSH_ASKPASS_REQUIRE=force", SocketEnv + "=" + s.listener.Addr().String()}
}

func (s *Server) Close() {
	s.cancel()
	s.listener.Close()
	s.wg.Wait()
	clear(s.answers)
	os.RemoveAll(filepath.Dir(s.listener.Addr().String()))
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	var q question
	if err := json.NewDecoder(io.LimitReader(c, 64<<10)).Decode(&q); err != nil {
		return
	}
	// Losing the helper cancels its pending terminal read as well.
	go func() { _, _ = io.Copy(io.Discard, c); cancel() }()
	if q.Kind != "secret" && q.Kind != "confirm" && q.Kind != "message" {
		q.Kind = kindOf("", q.Prompt)
	}
	s.questions.Lock()
	defer s.questions.Unlock()
	if ctx.Err() != nil {
		return
	}
	key := strings.TrimSpace(q.Prompt)
	reuse := q.Kind == "secret" && q.PID > 0 && reusable(key)
	if old, ok := s.answers[key]; reuse && ok {
		if !old.used[q.PID] {
			old.used[q.PID] = true
			_ = json.NewEncoder(c).Encode(response{Answer: old.text})
			return
		}
		delete(s.answers, key) // ssh asked again: the last answer did not work
	}
	answer, err := prompt(ctx, q)
	reply := response{Answer: answer}
	if err != nil {
		reply.Error = err.Error()
	}
	if err == nil && answer != "" && reuse {
		s.answers[key] = rememberedAnswer{answer, map[int]bool{q.PID: true}}
	}
	_ = json.NewEncoder(c).Encode(reply)
}

// Only recognizable password/key prompts may share an answer between ssh
// processes. Verification codes and arbitrary challenge responses may not.
func reusable(s string) bool {
	if strings.ContainsAny(s, "\r\n") {
		return false
	}
	if strings.HasPrefix(s, "Enter passphrase for key '") && strings.HasSuffix(s, "':") {
		return true
	}
	if host, ok := strings.CutSuffix(s, "'s password:"); ok && host != "" && !strings.ContainsAny(host, " \t") {
		return true
	}
	if strings.HasPrefix(s, "(") {
		host, rest, ok := strings.Cut(s[1:], ") ")
		return ok && host != "" && !strings.ContainsAny(host, " \t") && passwordPrompt(rest)
	}
	return false
}

func passwordPrompt(s string) bool {
	s = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), ":")))
	if s == "password" {
		return true
	}
	if host, ok := strings.CutPrefix(s, "password for "); ok {
		return host != "" && !strings.ContainsAny(host, " \t")
	}
	if host, ok := strings.CutSuffix(s, "'s password"); ok {
		return host != "" && !strings.ContainsAny(host, " \t")
	}
	for _, prefix := range []string{"ldap", "unix", "login", "domain", "account", "kerberos"} {
		if s == prefix+" password" {
			return true
		}
	}
	return false
}

func prompt(ctx context.Context, q question) (string, error) {
	if q.Kind == "message" {
		_, err := fmt.Fprintln(os.Stderr, strings.TrimRight(q.Prompt, "\r\n"))
		return "", err
	}
	reader, err := cancelreader.NewReader(os.Stdin)
	if err != nil {
		return "", err
	}
	defer reader.Close()
	restore := func() {}
	if q.Kind == "secret" {
		restore, err = hideInput()
		if err != nil {
			return "", fmt.Errorf("reading the terminal's state: %w", err)
		}
	}
	defer restore()
	resume := pauseTimeouts()
	defer resume()
	stop := context.AfterFunc(ctx, func() { reader.Cancel() })
	defer stop()
	if _, err := io.WriteString(os.Stderr, q.Prompt); err != nil {
		return "", err
	}
	var b [1]byte
	var answer strings.Builder
	for {
		n, err := reader.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				break
			}
			answer.WriteByte(b[0])
		}
		if err != nil {
			// ReadPassword reads the terminal descriptor directly: a
			// terminal EOF key is a zero-byte read, not the end of a
			// secret. Keep waiting for its newline, just as ssh does.
			if q.Kind == "secret" && errors.Is(err, io.EOF) && ctx.Err() == nil {
				continue
			}
			if q.Kind == "secret" {
				fmt.Fprintln(os.Stderr)
			}
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if errors.Is(err, io.EOF) && answer.Len() > 0 {
				return strings.TrimRight(answer.String(), "\r"), nil
			}
			return "", err
		}
	}
	if q.Kind == "secret" {
		fmt.Fprintln(os.Stderr)
	}
	return strings.TrimRight(answer.String(), "\r"), nil
}
