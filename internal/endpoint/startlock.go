package endpoint

// The environment through which a client that starts a server hands it the
// start lock it holds, as Rex's clients do.
const (
	StartLockFDEnv   = "REX_SERVER_START_LOCK_FD"
	StartLockHeldEnv = "REX_SERVER_START_LOCK_HELD"
)
