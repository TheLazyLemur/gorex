//go:build !windows

package main

import (
	"os"
	"strings"
	"syscall"
)

// longArgs starts the program again, as itself, with --add-dir and n
// directories of 200 characters after its arguments, as Claude Code is
// started with a command line far longer than a terminal's line.
func longArgs(n int) {
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	args := append(os.Args, "--add-dir")
	for range n {
		args = append(args, "/usr/lib/"+strings.Repeat("d", 200))
	}
	os.Unsetenv("LONG_ARGS")
	panic(syscall.Exec(exe, args, os.Environ()))
}
