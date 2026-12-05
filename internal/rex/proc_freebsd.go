package rex

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// kinfoProc is the head of FreeBSD's struct kinfo_proc on a 64-bit
// machine, as kern.proc.pid gives it: where the fields read are.
// shortcut: offsets from sys/user.h, never read on a FreeBSD machine (story 78 is cross-built only); check them on one, and add 32-bit machines' if one is needed.
const (
	kinfoProcSize = 1088
	kiPPID        = 76
	kiUID         = 168
	kiStat        = 388
	szomb         = 5
	// kinfoFileSize is struct kinfo_file's, as kern.proc.cwd gives it,
	// the path its last PATH_MAX bytes.
	kinfoFileSize = 1392
)

func kinfoProc(pid int) []byte {
	b, err := unix.SysctlRaw("kern.proc.pid", pid)
	if err != nil || len(b) != kinfoProcSize {
		return nil
	}
	return b
}

// inspect returns what can be read of process pid; a part that cannot be
// read is left empty.
func inspect(pid int) (p procInfo) {
	if pid <= 0 {
		return p
	}
	if k := kinfoProc(pid); k != nil {
		p.ppid = int(int32(binary.LittleEndian.Uint32(k[kiPPID:])))
		p.zombie = k[kiStat] == szomb
	}
	strs := func(name string) []string {
		b, err := unix.SysctlRaw(name, pid)
		if err != nil || len(b) == 0 {
			return nil
		}
		return strings.Split(string(bytes.TrimRight(b, "\x00")), "\x00")
	}
	p.args = strs("kern.proc.args")
	p.env = strs("kern.proc.env")
	if b, err := unix.SysctlRaw("kern.proc.pathname", pid); err == nil {
		p.path = string(bytes.TrimRight(b, "\x00"))
	}
	if b, err := unix.SysctlRaw("kern.proc.cwd", pid); err == nil && len(b) >= kinfoFileSize {
		path := b[kinfoFileSize-1024 : kinfoFileSize]
		if i := bytes.IndexByte(path, 0); i >= 0 {
			path = path[:i]
		}
		p.dir = string(path)
	}
	switch {
	case p.path != "":
		p.name = filepath.Base(p.path)
	case len(p.args) > 0:
		p.name = filepath.Base(p.args[0])
	}
	return p
}

// sysctlString is sysctl name's string, "" when it cannot be read.
func sysctlString(name string) string {
	s, _ := unix.Sysctl(name)
	return s
}

// sysctlUint64 is sysctl name's number, 0 when it cannot be read.
func sysctlUint64(name string) uint64 {
	n, _ := unix.SysctlUint64(name)
	return n
}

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
		if cred, err := unix.GetsockoptXucred(int(fd), 0, unix.LOCAL_PEERCRED); err == nil {
			uid, gid := int(cred.Uid), int(cred.Groups[0])
			p.UID, p.GID, p.Display = &uid, &gid, "uid "+strconv.Itoa(uid)
		}
	})
	return p
}

// uidOf returns the user a process runs as.
func uidOf(pid int) int {
	if k := kinfoProc(pid); k != nil {
		return int(binary.LittleEndian.Uint32(k[kiUID:]))
	}
	return 0
}

// noCtty keeps a terminal the server or a hook opens from becoming its
// controlling terminal.
const noCtty = syscall.O_NOCTTY

// terminalOf is the path of the controlling terminal of the process
// pid, empty when it has none.
// shortcut: none read on FreeBSD, so a Claude hook relays no resume clear there; read ki_tdev once a FreeBSD machine can check it.
func terminalOf(int) string { return "" }

// ctimeOf is when a file's contents or status last changed, its
// ctime, which no program can set back.
func ctimeOf(fi os.FileInfo) time.Time {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fi.ModTime()
	}
	return time.Unix(st.Ctimespec.Unix())
}

// defaultLang is the LANG a terminal gets when the server has no locale.
func defaultLang() string { return "en_US.UTF-8" }

// machineID is the machine's own ID, kern.hostuuid.
func machineID() string { return strings.TrimSpace(sysctlString("kern.hostuuid")) }

// systemEnv is what the system sets for every login; Rex reads none here.
func systemEnv() []string { return nil }
