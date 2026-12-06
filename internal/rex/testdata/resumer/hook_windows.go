package main

import (
	"os/exec"
	"syscall"
)

// hookCmd runs hook as an agent does, under cmd, which parses its command
// line itself: /s takes the quotes around the hook away and leaves those
// in it.
func hookCmd(hook string) *exec.Cmd {
	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /s /c "` + hook + `"`}
	return cmd
}
