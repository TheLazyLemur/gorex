//go:build darwin || freebsd || linux

package rex

import (
	"os"
	"os/exec"
)

// interruptible readies cmd for interruptCmd, which needs nothing here.
func interruptible(*exec.Cmd) {}

// interruptCmd interrupts cmd as Ctrl+C at its terminal does.
func interruptCmd(cmd *exec.Cmd) error { return cmd.Process.Signal(os.Interrupt) }
