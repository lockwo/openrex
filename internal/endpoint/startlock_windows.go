package endpoint

import "context"

// HoldStartLock does nothing: Windows servers listen on named pipes, which
// have no runtime record.
func HoldStartLock(context.Context, string) error { return nil }

// ReleaseStartLock does nothing on Windows.
func ReleaseStartLock() {}
