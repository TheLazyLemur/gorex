package rex

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

// procPidinfo and procPidfdinfo are libproc's proc_pidinfo and
// proc_pidfdinfo, bound on first use; nil when the library cannot be
// loaded.
var (
	procOnce      sync.Once
	procPidinfo   func(pid, flavor int32, arg uint64, buf unsafe.Pointer, size int32) int32
	procPidfdinfo func(pid, fd, flavor int32, buf unsafe.Pointer, size int32) int32
)

// A struct proc_vnodepathinfo, which PROC_PIDVNODEPATHINFO fills, is two
// vnode_info_path, the current directory's first: each a vnode_info of
// vnodeInfoSize bytes, then a path of MAXPATHLEN.
const (
	procPidVnodePathInfo = 9
	vnodeInfoSize        = 152
	maxPathLen           = 1024
)

// loadLibproc binds procPidinfo and procPidfdinfo, leaving them nil on
// failure.
func loadLibproc() {
	lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return
	}
	purego.RegisterLibFunc(&procPidinfo, lib, "proc_pidinfo")
	purego.RegisterLibFunc(&procPidfdinfo, lib, "proc_pidfdinfo")
}

// inspect reads what it can of the process pid.
func inspect(pid int) (p procInfo) {
	if pid <= 0 {
		return p
	}
	if b, err := unix.SysctlRaw("kern.procargs2", pid); err == nil && len(b) > 4 {
		p.invoked, p.args, p.env = parseProcargs(b)
	}
	procOnce.Do(loadLibproc)
	if procPidinfo != nil {
		buf := make([]byte, 2*(vnodeInfoSize+maxPathLen))
		if procPidinfo(int32(pid), procPidVnodePathInfo, 0, unsafe.Pointer(&buf[0]), int32(len(buf))) > 0 {
			p.dir = cString(buf[vnodeInfoSize : vnodeInfoSize+maxPathLen])
		}
	}
	// Last, so that a process that ended while it was read counts as
	// ended: an exiting one has lost its arguments, path and directory
	// before it is a zombie.
	if k, err := unix.SysctlKinfoProc("kern.proc.pid", pid); err == nil {
		p.name = cString(k.Proc.P_comm[:])
		p.ppid = int(k.Eproc.Ppid)
		const szomb, pWexit = 5, 0x2000
		p.zombie = k.Proc.P_stat == szomb || k.Proc.P_flag&pWexit != 0
	}
	if filepath.IsAbs(p.invoked) {
		p.path, _ = filepath.EvalSymlinks(p.invoked)
	}
	if p.path == "" {
		p.invoked = ""
	}
	return p
}

// parseProcargs reads kern.procargs2: argc, the executable's path, NUL
// padding, then argc arguments and the environment, NUL-separated. A
// program that renames its process (node's process.title, pi's) has
// overwritten its arguments with the title and NULs: the padding that
// follows is skipped, and the arguments it blanked are left out.
func parseProcargs(b []byte) (exe string, args, env []string) {
	if len(b) < 4 {
		return "", nil, nil
	}
	argc := int(binary.LittleEndian.Uint32(b))
	b = b[4:]
	end := bytes.IndexByte(b, 0)
	if end < 0 {
		return string(b), nil, nil
	}
	exe, b = string(b[:end]), b[end:]
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	for len(args) < argc && len(b) > 0 {
		s, rest, _ := bytes.Cut(b, []byte{0})
		args, b = append(args, string(s)), rest
	}
	if len(args) > 1 && !slices.ContainsFunc(args[1:], func(a string) bool { return a != "" }) {
		args = args[:1]
	}
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	for len(b) > 0 {
		s, rest, _ := bytes.Cut(b, []byte{0})
		b = rest
		if len(s) == 0 {
			break
		}
		env = append(env, string(s))
	}
	return exe, args, env
}

// cString is b up to its first NUL.
func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// sysctlString reads a string sysctl, "" when it cannot.
func sysctlString(name string) string {
	v, _ := unix.Sysctl(name)
	return v
}

// sysctlUint64 reads a number sysctl, 0 when it cannot.
func sysctlUint64(name string) uint64 {
	v, _ := unix.SysctlUint64(name)
	return v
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
		if cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED); err == nil {
			uid, gid := int(cred.Uid), int(cred.Groups[0])
			p.UID, p.GID, p.Display = &uid, &gid, "uid "+strconv.Itoa(uid)
		}
		if pid, err := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID); err == nil {
			p.PID = &pid
		}
	})
	return p
}

// uidOf returns the user a process runs as.
func uidOf(pid int) int {
	if k, err := unix.SysctlKinfoProc("kern.proc.pid", pid); err == nil {
		return int(k.Eproc.Ucred.Uid)
	}
	return 0
}

// noCtty keeps a terminal a hook opens from becoming its
// controlling terminal.
const noCtty = syscall.O_NOCTTY

// terminalOf is the path of the controlling terminal of the process
// pid, empty when it has none.
func terminalOf(pid int) string {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || k.Eproc.Tdev == -1 || k.Eproc.Tdev == 0 {
		return ""
	}
	return fmt.Sprintf("/dev/ttys%03d", unix.Minor(uint64(uint32(k.Eproc.Tdev))))
}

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

// machineID is the machine's own ID; none on macOS, whose homes are
// seldom shared, so its state is never kept per machine.
// shortcut: no ID on macOS (Rex's source for one is unprobed); read IOPlatformUUID if a shared Mac home needs it.
func machineID() string { return "" }

// systemEnv is what the system sets for every login; Rex reads none here.
func systemEnv() []string { return nil }
