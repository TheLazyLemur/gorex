//go:build !windows

package rexlua

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// start starts cmd, in a process group of its own when c has one, so that
// stopping it stops the programs it started too.
func (c *command) start(cmd *exec.Cmd) error {
	if c.group {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	return cmd.Start()
}

// ended has nothing to let go of: a process group ends by itself.
func (c *command) ended() {}

// exited says whether the program has ended.
// shortcut: one whose output a program it left holds open counts as running
// for up to a second more, and stopping it then stops that program, which
// Rex leaves; ask the process instead, as on Windows, to match it.
func (c *command) exited() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// signal sends sig to the program and, when sig stops it and the program
// has a group of its own, to the programs it started, as Rex does.
func (c *command) signal(sig syscall.Signal) error {
	if c.exited() {
		return os.ErrProcessDone
	}
	switch sig {
	case syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGKILL:
		if !c.group {
			break
		}
		if err := syscall.Kill(-c.cmd.Process.Pid, sig); !errors.Is(err, syscall.ESRCH) {
			return err
		}
		return os.ErrProcessDone
	}
	return c.cmd.Process.Signal(sig)
}
