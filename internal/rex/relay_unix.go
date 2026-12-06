//go:build darwin || freebsd || linux

package rex

import "os"

// openTerminalOf opens the controlling terminal of the process pid for
// writing, without it becoming this process's.
func openTerminalOf(pid int) (*os.File, error) {
	tty := terminalOf(pid)
	if tty == "" {
		return nil, os.ErrNotExist
	}
	return os.OpenFile(tty, os.O_WRONLY|noCtty, 0)
}
