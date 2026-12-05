// Package settings defines the connection and identity shared by local clients.
package settings

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/lockwo/openrex/internal/privatefs"
)

const DefaultURL = "http://127.0.0.1:7731"

// Dir is OpenRex's configuration directory. It sits beside Rex's: under
// XDG_CONFIG_HOME, or ~/.config, on every Unix system (macOS too), so the
// server never creates ~/Library; %AppData% on Windows.
func Dir() (string, error) {
	if runtime.GOOS == "windows" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, "openrex"), nil
	}
	if dir := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "openrex"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "openrex"), nil
}

func Loopback(host string) bool {
	return strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
}

func Endpoint() (string, error) {
	s := os.Getenv("OPENREX_URL")
	if s == "" {
		s = DefaultURL
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "https" && !(u.Scheme == "http" && Loopback(u.Hostname()))) {
		return "", errors.New("OPENREX_URL must be an HTTPS origin or a loopback HTTP origin")
	}
	return u.Scheme + "://" + u.Host, nil
}

// Token only provisions a credential on server startup. A mistyped client
// endpoint must never create a new identity or replace an existing one.
func Token(create bool) (string, error) {
	if token := os.Getenv("OPENREX_TOKEN"); token != "" {
		return validateToken(token)
	}
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "token")
	if create {
		if err = privatefs.EnsureDir(dir); err != nil {
			return "", err
		}
	}
	f, err := privatefs.OpenFile(path)
	if errors.Is(err, os.ErrNotExist) && create {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		token := base64.RawURLEncoding.EncodeToString(b[:])
		tmp, err := privatefs.CreateTemp(dir, ".token-*")
		if err != nil {
			return "", err
		}
		defer os.Remove(tmp.Name())
		// Publish a complete credential without overwriting a winner during
		// concurrent daemon startup. Even a slow reader never sees an empty file.
		if check, e := privatefs.OpenFile(tmp.Name()); e != nil {
			tmp.Close()
			return "", e
		} else {
			check.Close()
		}
		_, err = fmt.Fprintln(tmp, token)
		if err == nil {
			err = tmp.Sync()
		}
		if closeErr := tmp.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return "", err
		}
		if err = os.Link(tmp.Name(), path); errors.Is(err, os.ErrExist) {
			return Token(false)
		} else if err != nil {
			return "", err
		}
		return token, nil
	}
	if err != nil {
		return "", fmt.Errorf("read server credential (start openrex server run or set OPENREX_TOKEN): %w", err)
	}
	defer f.Close()
	const limit = 32 << 10
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "", err
	}
	if len(data) > limit {
		return "", errors.New("server credential file exceeds 32 KiB")
	}
	return validateToken(strings.TrimSpace(string(data)))
}

func validateToken(t string) (string, error) {
	if len(t) < 32 || strings.IndexFunc(t, func(r rune) bool { return r <= ' ' || r >= 127 }) >= 0 {
		return "", errors.New("OpenRex token must contain at least 32 printable non-space ASCII characters")
	}
	return t, nil
}
