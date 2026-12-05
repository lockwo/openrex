package terminfo

// writable reports whether this account may write path. Setup does not
// run on Windows, so nothing asks.
func writable(string) bool { return true }
