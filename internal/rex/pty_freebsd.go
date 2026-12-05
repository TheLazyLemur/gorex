package rex

import (
	"bytes"
	"fmt"
	"os"
	"os/user"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ioctlGetTermios reads a terminal's settings.
const ioctlGetTermios = unix.TIOCGETA

const defaultShell = "/bin/sh"

// fiodgname is FIODGNAME (sys/filio.h), which names a device, for a
// struct fiodgname_arg of 64-bit pointers.
const fiodgname = 0x80106678

func openMaster() (*os.File, string, error) {
	fd, _, e := syscall.Syscall(unix.SYS_POSIX_OPENPT, uintptr(os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC), 0, 0)
	if e != 0 {
		return nil, "", fmt.Errorf("pty: posix_openpt: %w", e)
	}
	master := os.NewFile(fd, "ptmx")
	var name [256]byte
	arg := struct {
		len int32
		buf unsafe.Pointer
	}{int32(len(name)), unsafe.Pointer(&name[0])}
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, fiodgname, uintptr(unsafe.Pointer(&arg))); e != 0 {
		master.Close()
		return nil, "", fmt.Errorf("pty: %w", e)
	}
	n := bytes.IndexByte(name[:], 0)
	if n < 0 {
		n = len(name)
	}
	return master, "/dev/" + string(name[:n]), nil
}

// accountShell returns the account's login shell as the password database
// holds it now; "" when it cannot be read.
func accountShell() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	b, _ := os.ReadFile("/etc/passwd")
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) == 7 && f[0] == u.Username {
			return f[6]
		}
	}
	return ""
}

// setupCgroups and inCgroup are Linux's alone.
func setupCgroups() {}

func inCgroup(string, *syscall.SysProcAttr) (string, func()) { return "", func() {} }
