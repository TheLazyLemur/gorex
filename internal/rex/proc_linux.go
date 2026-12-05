package rex

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// inspect returns the name, arguments and working directory of a process.
func inspect(pid int) (p procInfo) {
	if pid <= 0 {
		return
	}
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
		p.name = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
		p.args = strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	}
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid)); err == nil && len(b) > 0 {
		p.env = strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	}
	p.dir, _ = os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	p.path, _ = os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
		// The name, in parentheses, may hold spaces; the state and the
		// parent's ID follow it.
		if i := strings.LastIndexByte(string(b), ')'); i >= 0 {
			if f := strings.Fields(string(b[i+1:])); len(f) > 1 {
				p.zombie = f[0] == "Z"
				p.ppid, _ = strconv.Atoi(f[1])
			}
		}
	}
	return p
}

func sysctlString(string) string { return "" }

func sysctlUint64(string) uint64 { return 0 }

// peerPrincipal is who is at the other end of a connection to the
// socket, by the credentials the kernel gives.
func peerPrincipal(c net.Conn) principal {
	p := principal{Kind: "peer", Transport: "unix"}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		panic("rex: a connection that is not the Unix socket's")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return p
	}
	raw.Control(func(fd uintptr) {
		if cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			uid, gid, pid := int(cred.Uid), int(cred.Gid), int(cred.Pid)
			p.UID, p.GID, p.PID, p.Display = &uid, &gid, &pid, "uid "+strconv.Itoa(uid)
		}
	})
	return p
}

// uidOf returns the user a process runs as.
func uidOf(pid int) int {
	var st unix.Stat_t
	if unix.Stat(fmt.Sprintf("/proc/%d", pid), &st) == nil {
		return int(st.Uid)
	}
	return 0
}

// noCtty keeps a terminal the server or a hook opens from becoming its
// controlling terminal.
const noCtty = syscall.O_NOCTTY

// terminalOf is the path of the controlling terminal of the process
// pid, a pseudo-terminal's, empty when it has none.
func terminalOf(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	i := strings.LastIndexByte(string(b), ')')
	f := strings.Fields(string(b[i+1:]))
	if i < 0 || len(f) < 5 {
		return ""
	}
	dev, _ := strconv.Atoi(f[4])
	if major := unix.Major(uint64(dev)); major < 136 || major > 143 {
		return ""
	}
	return fmt.Sprintf("/dev/pts/%d", unix.Minor(uint64(dev))+256*(unix.Major(uint64(dev))-136))
}

// ctimeOf is when a file's contents or status last changed, its
// ctime, which no program can set back.
func ctimeOf(fi os.FileInfo) time.Time {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fi.ModTime()
	}
	return time.Unix(st.Ctim.Unix())
}
