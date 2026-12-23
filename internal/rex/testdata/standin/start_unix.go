//go:build !windows

package main

import "syscall"

// away starts a program in a session of its own.
func away() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }

// hasWindow is false: only Windows gives a program a console window.
func hasWindow() bool { return false }
