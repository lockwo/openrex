package terminfo

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// SystemGuardFile is the machine-wide guard, read through the Include of
// /etc/ssh/ssh_config.d/*.conf that OpenSSH's default ssh_config has.
const SystemGuardFile = "/etc/ssh/ssh_config.d/50-rex.conf"

// SystemSSHConfig is the machine-wide ssh configuration.
const SystemSSHConfig = "/etc/ssh/ssh_config"

// systemDefersTo is the account guard the machine-wide guard steps aside
// for, as the shell in its Match line spells it.
const systemDefersTo = "~/.config/rex/ssh_config"

// Paths are the files the ssh guard involves.
type Paths struct {
	Home       string
	ConfigDir  string // Rex's configuration directory
	SSHDir     string // ~/.ssh
	SystemFile string
}

// DefaultPaths finds the files for this account.
func DefaultPaths() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, fmt.Errorf("locating the home directory: %w", err)
	}
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		base = filepath.Join(home, ".config")
	}
	return Paths{Home: home, ConfigDir: filepath.Join(base, "rex"), SSHDir: filepath.Join(home, ".ssh"), SystemFile: SystemGuardFile}, nil
}

// GuardFile is this account's guard.
func (p Paths) GuardFile() string { return filepath.Join(p.ConfigDir, "ssh_config") }

// HostsFile lists the hosts recorded as having the entry.
func (p Paths) HostsFile() string { return filepath.Join(p.ConfigDir, "terminfo-hosts") }

// UserConfigFile is ~/.ssh/config.
func (p Paths) UserConfigFile() string { return filepath.Join(p.SSHDir, "config") }

// DefersTo is the account guard the machine-wide guard leaves the
// decision to.
func (p Paths) DefersTo() string { return filepath.Join(p.Home, ".config", "rex", "ssh_config") }

// IncludeComment precedes the Include line setup adds to ~/.ssh/config.
const IncludeComment = `# Added by "openrex terminfo setup". Remove it with "openrex terminfo remove".`

// SystemIncludeComment precedes the Include line setup --system adds to
// /etc/ssh/ssh_config on FreeBSD.
const SystemIncludeComment = `# Added by "openrex terminfo setup --system". Remove it with "openrex terminfo remove --system".`

// IncludeLine is the line that puts the account guard into effect.
func (p Paths) IncludeLine() string { return fmt.Sprintf("Include %q", p.GuardFile()) }

const guardTest = "[ x$TERM = x" + Name + " ]"

func matchBlock(criterion, test string) string {
	return fmt.Sprintf("Match %sexec \"%s\"\n    SetEnv TERM=%s\n", criterion, "/bin/sh -c '"+test+"'", Fallback)
}

// GuardFileContent is the account guard for the recorded hosts.
func GuardFileContent(hostsFile string, records []string) string {
	usable, _ := guardHosts(records)
	criterion := ""
	if len(usable) > 0 {
		criterion = "host !" + strings.Join(usable, ",!") + ",* "
	}
	return fmt.Sprintf(`# Written by "openrex terminfo setup". Rex owns this file and rewrites it, so
# edits made here are lost. Remove it with "openrex terminfo remove".
#
# Rex terminals may set TERM=%s. A host that has no terminfo entry by
# that name cannot run curses programs at all, so announce %s to
# every host except the ones recorded in
# %s
# as having the entry. Rex copies that list into the Match line below whenever
# it changes the file. After editing the file by hand, run "openrex terminfo setup"
# to copy it again. Outside a Rex terminal this block does nothing.

%s`, Name, Fallback, hostsFile, matchBlock(criterion, guardTest))
}

// SystemFileContent is the machine-wide guard.
func SystemFileContent() string {
	return fmt.Sprintf(`# Installed by Rex for every account on this machine.
#
# Rex terminals may set TERM=%s. A host that has no terminfo entry by
# that name cannot run curses programs at all, so announce %s to
# every host. An account that runs "openrex terminfo setup" gets a guard of its
# own in %s, which lets through the hosts the account
# records as having the entry, and this block leaves the decision to it.
# Outside a Rex terminal this block does nothing.

%s`, Name, Fallback, systemDefersTo, matchBlock("", guardTest+" && [ ! -f "+systemDefersTo+" ]"))
}

// CheckIncludePath rejects a guard path that an Include line cannot name.
func CheckIncludePath(path string) error {
	if i := strings.IndexAny(path, "\"\\%\n\r"); i >= 0 {
		return fmt.Errorf("ssh guard: cannot use %q in ssh configuration, because it contains %q (set XDG_CONFIG_HOME to use a configuration directory without it)", path, path[i:i+1])
	}
	return nil
}

// errInvalidHost prefixes every reason a host cannot be recorded.
var errInvalidHost = errors.New("invalid host")

const maxHostBytes = 1022

// ValidHost checks that the guard's Match line can name host.
func ValidHost(host string) error {
	switch {
	case strings.TrimSpace(host) == "":
		return fmt.Errorf("%w: it is blank", errInvalidHost)
	case strings.HasPrefix(host, "#"):
		return fmt.Errorf("%w: %q begins with #, which is a comment in this file", errInvalidHost, host)
	case len(host) > maxHostBytes:
		return fmt.Errorf("%w: %q is longer than %d bytes, which ssh cannot compare", errInvalidHost, host, maxHostBytes)
	}
	for _, r := range host {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-_:", r) {
			continue
		}
		return fmt.Errorf("%w: %q contains %q, and a host may use only letters, digits, '.', '-', '_' and ':'", errInvalidHost, host, string(r))
	}
	return nil
}

// guardHosts splits records into those the Match line can name, without
// repeats in any case, and those it cannot.
func guardHosts(records []string) (usable, unusable []string) {
next:
	for _, h := range records {
		if ValidHost(h) != nil {
			unusable = append(unusable, h)
			continue
		}
		for _, u := range usable {
			if strings.EqualFold(u, h) {
				continue next
			}
		}
		usable = append(usable, h)
	}
	return usable, unusable
}

// ReadHosts lists the recorded hosts in the order they were added. A
// missing file records none.
func ReadHosts(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var hosts []string
	for _, l := range strings.Split(string(b), "\n") {
		if isRecord(l) {
			hosts = append(hosts, strings.TrimSpace(l))
		}
	}
	return hosts, nil
}

func isRecord(line string) bool {
	l := strings.TrimSpace(line)
	return l != "" && !strings.HasPrefix(l, "#")
}

// AddHost records host, reporting false when it is already there in any
// case. A guard the account has is rewritten to let it through.
func (p Paths) AddHost(host string) (bool, error) {
	if err := ValidHost(host); err != nil {
		return false, err
	}
	hosts, err := ReadHosts(p.HostsFile())
	if err != nil {
		return false, err
	}
	for _, h := range hosts {
		if strings.EqualFold(h, host) {
			return false, nil
		}
	}
	b, err := os.ReadFile(p.HostsFile())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("reading %s: %w", p.HostsFile(), err)
	}
	s := string(b)
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	if err := writeHosts(p.HostsFile(), s+host+"\n"); err != nil {
		return false, err
	}
	return true, p.refreshGuard()
}

// RemoveHost forgets host in any case, reporting whether it was recorded.
func (p Paths) RemoveHost(host string) (bool, error) {
	b, err := os.ReadFile(p.HostsFile())
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading %s: %w", p.HostsFile(), err)
	}
	lines := strings.SplitAfter(string(b), "\n")
	kept := lines[:0]
	removed := false
	for _, l := range lines {
		if isRecord(l) && strings.EqualFold(strings.TrimSpace(l), host) {
			removed = true
			continue
		}
		kept = append(kept, l)
	}
	if !removed {
		return false, nil
	}
	if err := writeHosts(p.HostsFile(), strings.Join(kept, "")); err != nil {
		return false, err
	}
	return true, p.refreshGuard()
}

func writeHosts(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
	}
	return replaceFile(path, []byte(content), 0o600)
}

// refreshGuard copies the hosts into the account guard, if there is one.
func (p Paths) refreshGuard() error {
	if _, err := os.Stat(p.GuardFile()); err != nil {
		return nil
	}
	hosts, err := ReadHosts(p.HostsFile())
	if err != nil {
		return err
	}
	return replaceFile(p.GuardFile(), []byte(GuardFileContent(p.HostsFile(), hosts)), 0o644)
}

// replaceFile writes a file whole, through a temporary file beside it.
func replaceFile(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

// FileState compares a file with what it should hold: missing, current,
// stale or unreadable.
func FileState(path, want string) string {
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "missing"
	case err != nil:
		return "unreadable"
	case string(b) == want:
		return "current"
	}
	return "stale"
}

// IncludeStatus is where an ssh configuration file stands with an Include
// line, or what was done to it.
type IncludeStatus int

const (
	IncludeUnknown IncludeStatus = iota
	IncludeAdded
	IncludeFirst
	IncludeNotFirst
	IncludeSkipped
	IncludeRemoved
	IncludeAbsent
)

func (s IncludeStatus) String() string {
	names := []string{"unknown", "added", "already first", "not first", "skipped", "removed", "absent"}
	if int(s) < len(names) && s >= 0 {
		return names[s]
	}
	return fmt.Sprintf("IncludeStatus(%d)", int(s))
}

// sshConfig is an ssh configuration file as lines, with its line ending.
type sshConfig struct {
	lines  []string
	ending string
	exists bool
	// skip says why Rex leaves the file alone, "" when it may edit it.
	skip string
}

func readConfig(path string) (sshConfig, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return sshConfig{ending: "\n"}, nil
	}
	if err != nil {
		return sshConfig{}, fmt.Errorf("inspecting %s: %w", path, err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return sshConfig{skip: "it is a symbolic link, so a dotfile manager probably owns it", exists: true, ending: "\n"}, nil
	}
	if !writable(path) {
		return sshConfig{skip: "it is not writable by this account", exists: true, ending: "\n"}, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return sshConfig{}, fmt.Errorf("reading %s: %w", path, err)
	}
	c := sshConfig{exists: true, ending: "\n"}
	s := string(b)
	if strings.Contains(s, "\r\n") {
		c.ending = "\r\n"
	}
	if s != "" {
		c.lines = strings.Split(strings.TrimSuffix(strings.ReplaceAll(s, "\r\n", "\n"), "\n"), "\n")
	}
	return c, nil
}

func (c sshConfig) content() string {
	if len(c.lines) == 0 {
		return ""
	}
	return strings.Join(c.lines, c.ending) + c.ending
}

// cutKeyword splits a configuration line into its keyword and arguments.
func cutKeyword(line string) (string, string) {
	l := strings.TrimLeft(line, " \t")
	i := strings.IndexAny(l, " \t=")
	if i < 0 {
		return l, ""
	}
	rest := strings.TrimLeft(l[i:], " \t")
	rest = strings.TrimPrefix(rest, "=")
	return l[:i], strings.TrimLeft(rest, " \t")
}

// includedPaths are the files an Include line names.
func includedPaths(line string) []string {
	k, args := cutKeyword(line)
	if !strings.EqualFold(k, "include") {
		return nil
	}
	var paths []string
	for args != "" {
		if args[0] == '"' {
			end := strings.IndexByte(args[1:], '"')
			if end < 0 {
				paths = append(paths, args[1:])
				break
			}
			paths = append(paths, args[1:1+end])
			args = strings.TrimLeft(args[2+end:], " \t")
			continue
		}
		end := strings.IndexAny(args, " \t")
		if end < 0 {
			paths = append(paths, args)
			break
		}
		paths = append(paths, args[:end])
		args = strings.TrimLeft(args[end:], " \t")
	}
	return paths
}

// findInclude is the index of the first line including path, or -1.
func (c sshConfig) findInclude(path string) int {
	for i, l := range c.lines {
		for _, p := range includedPaths(l) {
			if p == path {
				return i
			}
		}
	}
	return -1
}

// onlyCommentsBefore reports whether every line above i is blank or a
// comment, so that nothing ssh parses comes first.
func (c sshConfig) onlyCommentsBefore(i int) bool {
	for _, l := range c.lines[:i] {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			return false
		}
	}
	return true
}

func (c sshConfig) includeStatus(path string) IncludeStatus {
	switch i := c.findInclude(path); {
	case i < 0:
		return IncludeAdded
	case c.onlyCommentsBefore(i):
		return IncludeFirst
	}
	return IncludeNotFirst
}

func writeConfig(path string, c sshConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
	}
	perm := os.FileMode(0o600)
	if fi, err := os.Stat(path); err == nil {
		perm = fi.Mode().Perm()
	}
	return replaceFile(path, []byte(c.content()), perm)
}

// IncludeResult is what adding or removing an Include line did.
type IncludeResult struct {
	Status IncludeStatus
	Reason string // why the file was left alone
}

// addInclude puts comment and include at the top of the file at path.
func addInclude(path, comment, include, target string, dry bool) (IncludeResult, error) {
	c, err := readConfig(path)
	if err != nil {
		return IncludeResult{}, err
	}
	if c.skip != "" {
		return IncludeResult{Status: IncludeSkipped, Reason: c.skip}, nil
	}
	if s := c.includeStatus(target); s != IncludeAdded {
		return IncludeResult{Status: s}, nil
	}
	c.lines = append([]string{comment, include}, c.lines...)
	if !dry {
		if err := writeConfig(path, c); err != nil {
			return IncludeResult{}, err
		}
	}
	return IncludeResult{Status: IncludeAdded}, nil
}

// removeInclude takes the include line, and the comment above it, out of
// the file at path.
func removeInclude(path, comment, target string, dry bool) (IncludeResult, error) {
	c, err := readConfig(path)
	if err != nil {
		return IncludeResult{}, err
	}
	if c.skip != "" {
		if !c.exists {
			return IncludeResult{Status: IncludeAbsent}, nil
		}
		return IncludeResult{Status: IncludeSkipped, Reason: c.skip}, nil
	}
	i := c.findInclude(target)
	if i < 0 {
		return IncludeResult{Status: IncludeAbsent}, nil
	}
	start := i
	if i > 0 && strings.TrimSpace(c.lines[i-1]) == comment {
		start = i - 1
	}
	c.lines = append(c.lines[:start:start], c.lines[i+1:]...)
	if !dry {
		if err := writeConfig(path, c); err != nil {
			return IncludeResult{}, err
		}
	}
	return IncludeResult{Status: IncludeRemoved}, nil
}

// AddInclude puts the account guard's Include line at the top of
// ~/.ssh/config.
func (p Paths) AddInclude(dry bool) (IncludeResult, error) {
	return addInclude(p.UserConfigFile(), IncludeComment, p.IncludeLine(), p.GuardFile(), dry)
}

// RemoveInclude takes it out again.
func (p Paths) RemoveInclude(dry bool) (IncludeResult, error) {
	return removeInclude(p.UserConfigFile(), IncludeComment, p.GuardFile(), dry)
}

// SystemIncludeLine includes the machine-wide guard's directory.
func SystemIncludeLine() string {
	return fmt.Sprintf("Include %q", filepath.Join(filepath.Dir(SystemGuardFile), "*.conf"))
}

// AddSystemInclude adds SystemIncludeLine to /etc/ssh/ssh_config.
func AddSystemInclude(dry bool) (IncludeResult, error) {
	return addInclude(SystemSSHConfig, SystemIncludeComment, SystemIncludeLine(), filepath.Join(filepath.Dir(SystemGuardFile), "*.conf"), dry)
}

// RemoveSystemInclude takes it out again.
func RemoveSystemInclude(dry bool) (IncludeResult, error) {
	return removeInclude(SystemSSHConfig, SystemIncludeComment, filepath.Join(filepath.Dir(SystemGuardFile), "*.conf"), dry)
}

// WriteGuard writes the account guard for the recorded hosts, reporting
// false when it already held that.
func (p Paths) WriteGuard(dry bool) (bool, error) {
	if err := CheckIncludePath(p.GuardFile()); err != nil {
		return false, err
	}
	hosts, err := ReadHosts(p.HostsFile())
	if err != nil {
		return false, err
	}
	want := GuardFileContent(p.HostsFile(), hosts)
	if FileState(p.GuardFile(), want) == "current" {
		return false, nil
	}
	if dry {
		return true, nil
	}
	if err := os.MkdirAll(p.ConfigDir, 0o755); err != nil {
		return false, fmt.Errorf("creating %s: %w", p.ConfigDir, err)
	}
	return true, replaceFile(p.GuardFile(), []byte(want), 0o644)
}

// RemoveFile deletes path, reporting false when there was none.
func RemoveFile(path string, dry bool) (bool, error) {
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if dry {
		return true, nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("removing %s: %w", path, err)
	}
	return true, nil
}

// WriteSystemFile writes the machine-wide guard, reporting false when it
// already held that.
func WriteSystemFile(dry bool) (bool, error) {
	want := SystemFileContent()
	if FileState(SystemGuardFile, want) == "current" {
		return false, nil
	}
	if dry {
		return true, nil
	}
	if err := os.MkdirAll(filepath.Dir(SystemGuardFile), 0o755); err != nil {
		return false, fmt.Errorf("creating %s: %w", filepath.Dir(SystemGuardFile), err)
	}
	return true, replaceFile(SystemGuardFile, []byte(want), 0o644)
}

// within reports whether path is dir or below it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
