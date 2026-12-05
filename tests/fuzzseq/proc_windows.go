package main

import "os/exec"

// ownGroup leaves c in the fuzzer's group: Windows has no process groups to
// set here.
func ownGroup(*exec.Cmd) {}
