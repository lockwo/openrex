// Command archive packs files into a .tar.gz or .zip with fixed modes and
// times, so the same inputs give the same archive on every platform.
//
//	go run ./tools/release/archive -o OUT.tar.gz|OUT.zip FILE[=NAME]...
//
// Each FILE goes in at the archive's top level as its base name, or as
// NAME. Files that are executable on disk, or end in .exe, get mode 0755.
// Times come from SOURCE_DATE_EPOCH if set.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func main() {
	out := flag.String("o", "", "the archive to write, ending in .tar.gz or .zip")
	flag.Parse()
	if *out == "" || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: archive -o OUT.tar.gz|OUT.zip FILE[=NAME]...")
		os.Exit(2)
	}
	if err := run(*out, flag.Args()); err != nil {
		os.Remove(*out)
		fmt.Fprintln(os.Stderr, "archive:", err)
		os.Exit(1)
	}
}

type entry struct {
	src, name string
	mode      int64
}

func run(out string, args []string) error {
	mtime := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	if s := os.Getenv("SOURCE_DATE_EPOCH"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return fmt.Errorf("SOURCE_DATE_EPOCH: %w", err)
		}
		mtime = time.Unix(n, 0).UTC()
	}
	var entries []entry
	seen := map[string]bool{}
	for _, a := range args {
		src, name, ok := strings.Cut(a, "=")
		if !ok {
			name = filepath.Base(src)
		}
		if seen[name] {
			return errors.New("two files named " + name)
		}
		seen[name] = true
		fi, err := os.Stat(src)
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return errors.New(src + " is not a regular file")
		}
		mode := int64(0o644)
		if fi.Mode()&0o111 != 0 || strings.HasSuffix(strings.ToLower(name), ".exe") {
			mode = 0o755
		}
		entries = append(entries, entry{src, name, mode})
	}

	f, err := os.Create(out)
	if err != nil {
		return err
	}
	switch {
	case strings.HasSuffix(out, ".tar.gz"):
		err = writeTar(f, entries, mtime)
	case strings.HasSuffix(out, ".zip"):
		err = writeZip(f, entries, mtime)
	default:
		err = errors.New(out + " does not end in .tar.gz or .zip")
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func writeTar(w io.Writer, entries []entry, mtime time.Time) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		b, err := os.ReadFile(e.src)
		if err != nil {
			return err
		}
		h := &tar.Header{Name: e.name, Mode: e.mode, Size: int64(len(b)), ModTime: mtime, Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if _, err := tw.Write(b); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func writeZip(w io.Writer, entries []entry, mtime time.Time) error {
	zw := zip.NewWriter(w)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate, Modified: mtime}
		h.SetMode(os.FileMode(e.mode))
		fw, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		src, err := os.Open(e.src)
		if err != nil {
			return err
		}
		_, err = io.Copy(fw, src)
		src.Close()
		if err != nil {
			return err
		}
	}
	return zw.Close()
}
