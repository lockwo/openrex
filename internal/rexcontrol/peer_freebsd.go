package rexcontrol

// FreeBSD's xucred carries no process ID on the supported releases.
func peerPID(int) int { return 0 }
