// Package home keeps the user's choice of home server: the server that is
// the source of truth for the host directory. The choice is home.json in
// the state directory, which REX_HOME overrides for one command. Without
// either, the home is this machine's own server.
package home

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/lockwo/openrex/internal/transport"
)

// Source says where the home came from.
type Source int

const (
	Default Source = iota // nothing chosen: this machine
	File                  // home.json
	Env                   // REX_HOME
)

func (s Source) String() string {
	switch s {
	case File:
		return "file"
	case Env:
		return "env"
	}
	return "default"
}

// Record is the home in effect.
type Record struct {
	Endpoint string
	// HostID is the host ID the server reported when it was chosen. It is
	// empty for REX_HOME and for a file that does not record one.
	HostID string
	Label  string
	Source Source
	// Path is home.json, for a home read from it.
	Path string
}

// IsThisMachine reports whether the home is this machine's own server.
func (r Record) IsThisMachine() bool { return r.Source == Default }

// Name is how output names the home.
func (r Record) Name() string {
	switch {
	case r.IsThisMachine():
		return "this machine"
	case r.Label != "":
		return r.Label
	}
	return DefaultLabel(r.Endpoint)
}

// ErrEnvSet is the refusal to change home.json while REX_HOME overrides it.
var ErrEnvSet = errors.New("the home is set by REX_HOME, unset it to change home.json")

// Path is home.json below the state directory.
func Path(stateDir string) string { return filepath.Join(stateDir, "home.json") }

// recordFile is home.json.
type recordFile struct {
	Version  int    `json:"version"`
	Endpoint string `json:"endpoint"`
	HostID   string `json:"host_id"`
	Label    string `json:"label"`
}

// Resolve finds the home: REX_HOME, else home.json, else this machine.
func Resolve(stateDir string) (Record, error) {
	if v := os.Getenv("REX_HOME"); v != "" {
		if _, err := transport.Parse(v); err != nil {
			return Record{}, fmt.Errorf("REX_HOME: %v", err)
		}
		return Record{Endpoint: v, Source: Env}, nil
	}
	path := Path(stateDir)
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Record{}, nil
	}
	if err != nil {
		return Record{}, fmt.Errorf("reading %s: %v", path, err)
	}
	var f recordFile
	if err := json.Unmarshal(b, &f); err != nil {
		return Record{}, fmt.Errorf("reading %s: %v", path, err)
	}
	if f.Version > 1 {
		return Record{}, fmt.Errorf("%s: home.json was written by a newer OpenRex (version %d), upgrade OpenRex or remove the file", path, f.Version)
	}
	if _, err := transport.Parse(f.Endpoint); err != nil {
		return Record{}, fmt.Errorf("%s: %v", path, err)
	}
	return Record{Endpoint: f.Endpoint, HostID: f.HostID, Label: f.Label, Source: File, Path: path}, nil
}

// Set writes r to home.json.
func Set(stateDir string, r Record) error {
	if os.Getenv("REX_HOME") != "" {
		return ErrEnvSet
	}
	b, err := json.MarshalIndent(recordFile{1, r.Endpoint, r.HostID, r.Label}, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(Path(stateDir), append(b, '\n'))
}

// Unset removes home.json. It succeeds if there is none.
func Unset(stateDir string) error {
	if os.Getenv("REX_HOME") != "" {
		return ErrEnvSet
	}
	if err := os.Remove(Path(stateDir)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// WriteFileAtomic replaces path with b, readable by its owner only.
func WriteFileAtomic(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(b); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// DefaultLabel names a home by its endpoint: a socket's file name, or the
// host name of a network endpoint.
func DefaultLabel(endpoint string) string {
	s, err := transport.Parse(endpoint)
	switch {
	case err != nil:
		return endpoint
	case s.Pipe:
		return strings.TrimPrefix(s.Path, `\\.\pipe\`)
	case s.IsLocal():
		return filepath.Base(s.Path)
	case s.SSH != nil:
		return s.SSH.Hostname()
	case len(s.Bases) > 0:
		if u, err := url.Parse(s.Bases[0]); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return endpoint
}

// DataDir is where this machine keeps what it knows of a home: below the
// home's host ID when known, else below a hash of its endpoint.
func DataDir(stateDir string, r Record) string {
	name := r.HostID
	if name == "" {
		sum := sha256.Sum256([]byte(r.Endpoint))
		name = "endpoint-" + hex.EncodeToString(sum[:16])
	}
	return filepath.Join(stateDir, "homes", name)
}
