package endpoint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Record is a running server's runtime record, as Rex keeps it: what it
// listens on, its pid, its instance and when its process started.
type Record struct {
	Endpoint   string `json:"endpoint"`
	PID        int    `json:"pid"`
	InstanceID string `json:"instance_id"`
	StartID    string `json:"start_id"`
}

// RecordPath is where the server listening on endpointURL keeps its
// runtime record: servers/<sha256 of the URL>/runtime.json in the runtime
// root, as on Rex.
func RecordPath(endpointURL string) (string, error) {
	root, err := RuntimeRoot()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(endpointURL))
	return filepath.Join(root, "servers", hex.EncodeToString(sum[:]), "runtime.json"), nil
}

// WriteRecord replaces the record at path in one step, private to this
// account.
func WriteRecord(path string, r Record) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".runtime-*.json")
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// ReadRecord reads the record at path. Its error names the file, as Rex's
// server stop reports it when no server answers.
func ReadRecord(path string) (Record, error) {
	var r Record
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("decoding server runtime record: %w", err)
	}
	return r, nil
}

// RemoveRecord removes the record at path if it is still instance's, as a
// server does when it exits.
func RemoveRecord(path, instance string) {
	if r, err := ReadRecord(path); err == nil && r.InstanceID == instance {
		os.Remove(path)
	}
}
