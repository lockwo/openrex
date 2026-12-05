package terminfo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// probeHost is the destination asked about when no real host matters. ssh
// -G only prints the configuration it would use, so nothing connects.
const probeHost = "rex-guard-probe.invalid"

// probeTimeout bounds each ssh -V and ssh -G run.
const probeTimeout = 5 * time.Second

// SetEnvTermVersion is the first OpenSSH whose SetEnv can replace TERM.
const SetEnvTermVersion = "8.7"

// SetEnvVersion is the first OpenSSH that reads the SetEnv keyword at all.
const SetEnvVersion = "7.8"

// Client is the ssh client on PATH.
type Client struct {
	Path    string
	Version string // what ssh -V printed, trimmed
	Major   int    // 0 when Version names no OpenSSH release
	Minor   int
	err     error // ssh -V failed
}

// LookClient finds ssh on PATH without asking for its version, or returns
// nil.
func LookClient() *Client {
	path, err := exec.LookPath("ssh")
	if err != nil {
		return nil
	}
	return &Client{Path: path}
}

// FindClient looks ssh up on PATH and asks for its version. It returns nil
// when there is no ssh.
func FindClient() *Client {
	path, err := exec.LookPath("ssh")
	if err != nil {
		return nil
	}
	c := &Client{Path: path}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-V")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		c.err = fmt.Errorf("ssh -V did not finish within %s", probeTimeout)
	} else if err != nil {
		c.err = fmt.Errorf("ssh -V failed: %w", err)
	}
	c.Version = strings.TrimSpace(string(out))
	c.Major, c.Minor = parseVersion(c.Version)
	return c
}

var versionPattern = regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`)

func parseVersion(v string) (int, int) {
	m := versionPattern.FindStringSubmatch(v)
	if m == nil {
		return 0, 0
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major, minor
}

func (c *Client) atLeast(major, minor int) bool {
	return c.Major > major || c.Major == major && c.Minor >= minor
}

// Known reports whether ssh -V named an OpenSSH release.
func (c *Client) Known() bool { return c != nil && c.Major != 0 }

// SupportsSetEnv reports whether this ssh's SetEnv can replace TERM, taking
// an unknown version to be able to.
func (c *Client) SupportsSetEnv() bool { return !c.Known() || c.atLeast(8, 7) }

// AcceptsSetEnv reports whether this ssh reads the SetEnv keyword at all,
// taking an unknown version to.
func (c *Client) AcceptsSetEnv() bool { return !c.Known() || c.atLeast(7, 8) }

// Resolved is what ssh -G printed: one "keyword value" pair per line.
type Resolved []string

// Field is the first value of keyword.
func (r Resolved) Field(keyword string) string {
	for _, l := range r {
		k, v, _ := strings.Cut(l, " ")
		if strings.EqualFold(k, keyword) {
			return v
		}
	}
	return ""
}

// DowngradesTERM reports whether ssh would send TERM=xterm-256color.
func (r Resolved) DowngradesTERM() bool {
	for _, l := range r {
		k, v, _ := strings.Cut(l, " ")
		if !strings.EqualFold(k, "setenv") {
			continue
		}
		for _, f := range strings.Fields(v) {
			if f == "TERM="+Fallback {
				return true
			}
		}
	}
	return false
}

// Resolve runs ssh -G for destination with TERM set to term. args come
// before the destination: ssh options, or -F and a file.
func (c *Client) Resolve(term string, args []string, destination string) (Resolved, error) {
	argv := append([]string{"-G"}, args...)
	argv = append(argv, "--", destination)
	out, err := c.run(term, argv)
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			if msg := strings.TrimSpace(string(exit.Stderr)); msg != "" {
				return nil, fmt.Errorf("ssh -G %s: %w: %s", destination, err, msg)
			}
		}
		return nil, fmt.Errorf("ssh -G %s: %w", destination, err)
	}
	return splitLines(out), nil
}

func (c *Client) run(term string, argv []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Path, argv...)
	cmd.Env = withTerm(term)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("did not finish within %s", probeTimeout)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		exit.Stderr = stderr.Bytes()
	}
	return out, err
}

// withTerm is this process's environment with TERM replaced.
func withTerm(term string) []string {
	env := os.Environ()
	out := env[:0:0]
	for _, kv := range env {
		if !strings.HasPrefix(kv, "TERM=") {
			out = append(out, kv)
		}
	}
	return append(out, "TERM="+term)
}

func splitLines(b []byte) Resolved {
	var r Resolved
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimRight(l, "\r"); l != "" {
			r = append(r, l)
		}
	}
	return r
}

// Guard is what the decision found out about ssh: whether it would replace
// the terminal type for hosts without the entry.
type Guard struct {
	State  string // active, absent, ssh-too-old or no-ssh-client
	Detail string
}

// Satisfied reports whether the name can be claimed: ssh downgrades it, or
// there is no ssh to carry it anywhere.
func (g Guard) Satisfied() bool { return g.State == "active" || g.State == "no-ssh-client" }

func (g Guard) String() string { return g.State }

// Describe says what the state means for a host without the entry.
func (g Guard) Describe() string {
	switch g.State {
	case "active":
		return "ssh would send " + Fallback + " to hosts not recorded as having the entry"
	case "ssh-too-old":
		return "this ssh ignores SetEnv TERM, so no guard can stop it forwarding the name"
	case "no-ssh-client":
		return "there is no ssh client here, so the name cannot travel to another host"
	}
	return "ssh would forward the name to hosts that may not have the entry"
}

// probeGuard asks the ssh on PATH what it would send to a host that has no
// entry.
func probeGuard() Guard {
	c := FindClient()
	if c == nil {
		return Guard{State: "no-ssh-client"}
	}
	if c.err != nil {
		return Guard{State: "absent", Detail: c.err.Error()}
	}
	if !c.Known() {
		return Guard{State: "ssh-too-old", Detail: "ssh -V named no OpenSSH version, and SetEnv TERM needs " + SetEnvTermVersion + " or later"}
	}
	if !c.SupportsSetEnv() {
		return Guard{State: "ssh-too-old", Detail: "this ssh is " + c.Version + ", and SetEnv TERM needs OpenSSH " + SetEnvTermVersion + " or later"}
	}
	out, err := c.run(Name, []string{"-G", probeHost})
	if err != nil {
		if strings.HasPrefix(err.Error(), "did not finish") {
			return Guard{State: "absent", Detail: "ssh -G " + err.Error()}
		}
		return Guard{State: "absent", Detail: "ssh -G failed: " + err.Error()}
	}
	if splitLines(out).DowngradesTERM() {
		return Guard{State: "active"}
	}
	return Guard{State: "absent", Detail: "ssh -G would forward TERM unchanged"}
}
