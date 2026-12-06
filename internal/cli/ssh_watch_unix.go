//go:build !windows

package cli

import (
	"os/exec"
	"strconv"
	"syscall"
)

// inOwnGroup has cmd start a process group of its own, as Rex's forward
// does, which neither a Ctrl-C nor watch's shell reaches by mistake.
func inOwnGroup(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

// watch starts Rex's watchdog for cmd's process group: a shell that ends
// the group once its input closes, which it does when this process ends,
// even killed by a signal it cannot catch. stop ends the shell alone.
func watch(cmd *exec.Cmd) (stop func(), err error) {
	w := exec.Command("/bin/sh", "-c", `read _; kill -s TERM -- "$1"`, "sh", "-"+strconv.Itoa(cmd.Process.Pid))
	inOwnGroup(w)
	if _, err := w.StdinPipe(); err != nil {
		return nil, err
	}
	if err := w.Start(); err != nil {
		return nil, err
	}
	return func() { w.Process.Kill(); w.Wait() }, nil
}
