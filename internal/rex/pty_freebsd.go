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

// openMaster opens a new pseudo-terminal's master side and returns it
// with the path of its slave. FreeBSD's posix_openpt needs no grantpt or
// unlockpt after it.
func openMaster() (*os.File, string, error) {
	fd, _, errno := syscall.Syscall(unix.SYS_POSIX_OPENPT, uintptr(unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC), 0, 0)
	if errno != 0 {
		return nil, "", fmt.Errorf("pty: posix_openpt: %w", errno)
	}
	master := os.NewFile(fd, "ptmx")
	var buf [256]byte
	// struct fiodgname_arg: the buffer's length, then the buffer.
	arg := struct {
		len int32
		buf unsafe.Pointer
	}{int32(len(buf)), unsafe.Pointer(&buf[0])}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), fiodgname, uintptr(unsafe.Pointer(&arg))); errno != 0 {
		master.Close()
		return nil, "", fmt.Errorf("pty: %w", errno)
	}
	name := buf[:]
	if i := bytes.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	return master, "/dev/" + string(name), nil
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
