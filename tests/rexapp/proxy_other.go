//go:build !unix

package main

import (
	"fmt"
	"os"
)

func proxy(string, string) {
	fmt.Fprintln(os.Stderr, "rexapp: -proxy needs SIGUSR1, which this system lacks")
	os.Exit(1)
}
