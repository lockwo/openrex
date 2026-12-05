//go:build !windows

package cli

import (
	"context"
	"os"

	endpoints "github.com/lockwo/openrex/internal/endpoint"
)

// lockStart takes the start lock that serializes server starts, and
// returns the locked file to hand to the server it starts.
func lockStart(ctx context.Context, path string) (release func(), handoff *os.File, err error) {
	f, err := endpoints.LockStart(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	return func() { f.Close() }, f, nil
}
