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

// The ioctls of grantpt, unlockpt and ptsname on macOS (sys/ttycom.h).
const (
	tiocptygrant = 0x20007454
	tiocptyunlk  = 0x20007452
	tiocptygname = 0x40807453
)

func openMaster() (*os.File, string, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", fmt.Errorf("pty: %w", err)
	}
	var name [128]byte
	for _, step := range []struct {
		req uintptr
		arg unsafe.Pointer
	}{{tiocptygrant, nil}, {tiocptyunlk, nil}, {tiocptygname, unsafe.Pointer(&name[0])}} {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), step.req, uintptr(step.arg)); e != 0 {
			master.Close()
			return nil, "", fmt.Errorf("pty: %w", e)
		}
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
