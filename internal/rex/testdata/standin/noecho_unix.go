//go:build darwin || freebsd || linux

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// noEcho turns its terminal's echo off, as stty -echo does.
func noEcho() error {
	fd := int(os.Stdin.Fd())
	t, err := unix.IoctlGetTermios(fd, getTermios)
	if err != nil {
		return err
	}
	t.Lflag &^= unix.ECHO
	return unix.IoctlSetTermios(fd, setTermios, t)
}
