package rex

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// interruptible has cmd start in a process group of its own, which
// interruptCmd can reach alone.
func interruptible(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
}

// interruptCmd interrupts cmd as Ctrl+Break at its console does: Windows
// sends a process no signal.
func interruptCmd(cmd *exec.Cmd) error {
	return windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(cmd.Process.Pid))
}
