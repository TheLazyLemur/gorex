//go:build darwin || freebsd || linux

package rex

import (
	"os"
	"os/exec"
	"syscall"
)

// interruptible has cmd start in a process group of its own, which
// killGroup can end with all it started.
func interruptible(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

// interruptCmd interrupts cmd as Ctrl+C at its terminal does.
func interruptCmd(cmd *exec.Cmd) error { return cmd.Process.Signal(os.Interrupt) }

// killGroup kills cmd's process group: cmd and what it started.
func killGroup(cmd *exec.Cmd) { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
