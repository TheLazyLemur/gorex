package main

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// away starts a program out of this one's job, which must allow it.
func away() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: windows.CREATE_BREAKAWAY_FROM_JOB}
}

var procGetConsoleWindow = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleWindow")

// hasWindow says whether this program's console has a window.
func hasWindow() bool {
	h, _, _ := procGetConsoleWindow.Call()
	return h != 0
}
