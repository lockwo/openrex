// Package hostid keeps a server's host identity: a random UUID in the
// host-id file of its state directory, made on first start and kept from
// then on, so each state directory is a host of its own, as on Rex.
package hostid

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/google/uuid"
)

// FileName is the host identity file below the state directory.
const FileName = "host-id"

// ID returns the host ID kept in stateDir, creating it on first use.
func ID(stateDir string) (string, error) {
	path := filepath.Join(stateDir, FileName)
	id, err := read(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return id, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", fmt.Errorf("creating host identity directory: %w", err)
	}
	tmp, err := os.CreateTemp(stateDir, FileName+"-*.tmp")
	if err != nil {
		return "", fmt.Errorf("creating host identity file: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(uuid.NewString() + "\n"); err != nil {
		tmp.Close()
		return "", fmt.Errorf("writing host identity file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("closing host identity file: %w", err)
	}
	// A link never replaces an identity another server published first.
	if err := os.Link(tmp.Name(), path); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("publishing host identity: %w", err)
	}
	return read(path)
}

func read(path string) (string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if err != nil {
		return "", fmt.Errorf("reading host identity: %w", err)
	}
	id := string(bytes.TrimSpace(b))
	if id == "" {
		return "", fmt.Errorf("host identity file %s is empty", path)
	}
	return id, nil
}
