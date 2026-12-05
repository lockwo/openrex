package privatefs

import "os"

// Linux reflects effective POSIX.1e access grants in the group-class mask
// of st_mode. privateMode already required that mask and other bits be zero.
func aclPrivate(*os.File) bool { return true }
