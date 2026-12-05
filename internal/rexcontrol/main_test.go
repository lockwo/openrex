package rexcontrol

import (
	"testing"

	"github.com/lockwo/openrex/internal/testshell"
)

// Terminals start the account's login shell; testshell keeps it, and what
// it finds on PATH, inside the test.
func TestMain(m *testing.M) { testshell.Main(m.Run) }
