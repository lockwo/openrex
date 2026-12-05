// Package privatefs opens per-user secrets and checks state directories. It
// never relaxes permissions or repairs an existing file on the user's behalf.
package privatefs

import (
	"errors"
	"os"
	"path/filepath"
)

var errPrivate = errors.New("must be owned by the current user with private permissions")

// OpenFile returns a readable handle to a private regular file, never a link
// or special device. The handle, not just the path, must pass the proof.
func OpenFile(path string) (*os.File, error) {
	p, err := localPath(path)
	if err != nil {
		return nil, err
	}
	return checkedOpen(p, false)
}

// EnsureDir creates a private leaf if missing and validates existing leaves.
// A caller supplying a custom state path must control its parent directory.
func EnsureDir(path string) error {
	// Downstream state writes use path, so never check a cleaned spelling
	// different from the one they will use (e.g. a link followed by "..").
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return &os.PathError{Op: "private directory", Path: path, Err: os.ErrInvalid}
	}
	p, err := localPath(path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	if err := createDir(p); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	f, err := checkedOpen(p, true)
	if err != nil {
		return err
	}
	return f.Close()
}

// CreateTemp creates a new file in a private directory that OpenFile
// accepts once written, named as os.CreateTemp names it. On Windows its
// owner is the current user even when an elevated token would default it
// to the Administrators group.
func CreateTemp(dir, pattern string) (*os.File, error) {
	return createTemp(dir, pattern)
}

func checkedOpen(p string, dir bool) (*os.File, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if dir && !fi.IsDir() || !dir && !fi.Mode().IsRegular() {
		return nil, &os.PathError{Op: "private open", Path: p, Err: errors.New("unexpected file type")}
	}
	return openPrivate(p, fi)
}
