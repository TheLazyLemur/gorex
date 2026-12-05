package rex

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ioctlGetTermios reads a terminal's settings.
const ioctlGetTermios = unix.TIOCGETA

const defaultShell = "/bin/zsh"

// The ioctls behind grantpt, unlockpt and ptsname (sys/ttycom.h).
const (
	tiocptygrant = 0x20007454
	tiocptyunlk  = 0x20007452
	tiocptygname = 0x40807453
)

// openMaster opens a new pseudo-terminal's master and returns it with
// its slave's name.
func openMaster() (*os.File, string, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", fmt.Errorf("pty: %w", err)
	}
	var name [128]byte
	err = onFD(master, func(fd int) error {
		for _, req := range [][2]uintptr{{tiocptygrant, 0}, {tiocptyunlk, 0}, {tiocptygname, uintptr(unsafe.Pointer(&name[0]))}} {
			if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req[0], req[1]); errno != 0 {
				return errno
			}
		}
		return nil
	})
	if err != nil {
		master.Close()
		return nil, "", fmt.Errorf("pty: %w", err)
	}
	n := bytes.IndexByte(name[:], 0)
	if n < 0 {
		n = len(name)
	}
	return master, string(name[:n]), nil
}

// accountShell returns the account's login shell as the directory holds
// it now, as Rex reads it with dscl; "" when it cannot be read.
func accountShell() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	out, _ := exec.Command("/usr/bin/dscl", ".", "-read", "/Users/"+u.Username, "UserShell").Output()
	_, sh, _ := strings.Cut(string(out), "UserShell:")
	return strings.TrimSpace(sh)
}

// setupCgroups and inCgroup are Linux's alone.
func setupCgroups() {}

func inCgroup(string, *syscall.SysProcAttr) (string, func()) { return "", func() {} }
