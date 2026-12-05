package cli

import (
	"context"
	"os"
	"time"

	"github.com/gofrs/flock"
)

// lockStart takes the start lock that serializes server starts. Windows
// servers take no start lock, so there is nothing to hand over.
func lockStart(ctx context.Context, path string) (release func(), handoff *os.File, err error) {
	lock := flock.New(path)
	if _, err := lock.TryLockContext(ctx, 50*time.Millisecond); err != nil {
		return nil, nil, err
	}
	return func() { lock.Unlock() }, nil, nil
}
