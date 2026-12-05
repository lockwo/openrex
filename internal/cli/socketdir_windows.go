package cli

// checkSocketDir: a Windows server listens on a named pipe, which has no
// directory to check.
func checkSocketDir(string) error { return nil }
