package rexlua

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// ownGroup starts cmd without a console window of its own, as Rex does.
// shortcut: the programs cmd starts are not stopped with it; put it in a
// job object when a Windows script needs them stopped.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
}

// signal ends the program: Windows has no signals.
func (c *command) signal(syscall.Signal) error { return c.cmd.Process.Kill() }
