package settings

import (
	"testing"

	"github.com/lockwo/openrex/internal/testtemp"
)

func TestConcurrentProvisionKeepsOneCredential(t *testing.T) {
	dir := testtemp.Dir(t)
	for _, k := range []string{"HOME", "APPDATA", "XDG_CONFIG_HOME"} {
		t.Setenv(k, dir)
	}
	t.Setenv("OPENREX_TOKEN", "")
	type result struct {
		token string
		err   error
	}
	start := make(chan struct{})
	done := make(chan result, 8)
	for range cap(done) {
		go func() { <-start; s, err := Token(true); done <- result{s, err} }()
	}
	close(start)
	var winner string
	for range cap(done) {
		r := <-done
		if r.err != nil {
			t.Errorf("provisioning: %v", r.err)
			continue
		}
		if winner == "" {
			winner = r.token
		} else if r.token != winner {
			t.Error("concurrent callers received different credentials")
		}
	}
	if s, err := Token(false); err != nil || s != winner || winner == "" {
		t.Errorf("published credential does not match: %v", err)
	}
}
