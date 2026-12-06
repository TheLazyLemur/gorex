//go:build darwin || freebsd || linux

package main

import (
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

// holdOn ignores the signals the terminal's keys send, and keeps what was
// typed when one interrupts, as stty noflsh does.
func holdOn() {
	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTSTP)
	fd := int(os.Stdin.Fd())
	if t, err := unix.IoctlGetTermios(fd, getTermios); err == nil {
		t.Lflag |= unix.NOFLSH
		unix.IoctlSetTermios(fd, setTermios, t)
	}
}
