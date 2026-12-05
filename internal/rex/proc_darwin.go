package rex

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

// procPidinfo is libproc's proc_pidinfo, loaded on first use.
var (
	procOnce    sync.Once
	procPidinfo func(pid, flavor int32, arg uint64, buf unsafe.Pointer, size int32) int32
)

const (
	procPidVnodePathInfo = 9
	// struct proc_vnodepathinfo: two vnode_info_path, each a vnode_info
	// (152 bytes) and a path of MAXPATHLEN bytes; the first is the
	// current directory.
	vnodeInfoSize = 152
	maxPathLen    = 1024
)

func loadLibproc() {
	lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return
	}
	purego.RegisterLibFunc(&procPidinfo, lib, "proc_pidinfo")
}

// inspect returns the name, arguments and working directory of a process.
func inspect(pid int) (p procInfo) {
	if pid <= 0 {
		return
	}
	if raw, err := unix.SysctlRaw("kern.procargs2", pid); err == nil && len(raw) > 4 {
		argc := int(binary.LittleEndian.Uint32(raw))
		rest := raw[4:]
		// The executable's path, then NULs up to the arguments.
		if i := bytes.IndexByte(rest, 0); i >= 0 {
			p.invoked, rest = string(rest[:i]), rest[i:]
		}
		for len(rest) > 0 && rest[0] == 0 {
			rest = rest[1:]
		}
		for len(rest) > 0 {
			i := bytes.IndexByte(rest, 0)
			if i < 0 {
				i = len(rest)
			}
			if len(p.args) < argc {
				p.args = append(p.args, string(rest[:i]))
			} else if i == 0 {
				break
			} else {
				p.env = append(p.env, string(rest[:i]))
			}
			rest = rest[min(i+1, len(rest)):]
		}
	}
	procOnce.Do(loadLibproc)
	if procPidinfo != nil {
		var buf [2 * (vnodeInfoSize + maxPathLen)]byte
		if procPidinfo(int32(pid), procPidVnodePathInfo, 0, unsafe.Pointer(&buf[0]), int32(len(buf))) > 0 {
			path := buf[vnodeInfoSize : vnodeInfoSize+maxPathLen]
			if i := bytes.IndexByte(path, 0); i >= 0 {
				path = path[:i]
			}
			p.dir = string(path)
		}
	}
	// Its state last: one that ended while it was read is counted so.
	if k, err := unix.SysctlKinfoProc("kern.proc.pid", pid); err == nil {
		comm := k.Proc.P_comm[:]
		if i := bytes.IndexByte(comm, 0); i >= 0 {
			comm = comm[:i]
		}
		p.name = string(comm)
		p.ppid = int(k.Eproc.Ppid)
		// SZOMB, or P_WEXIT: an exiting process has lost its path,
		// arguments and directory before it is a zombie.
		p.zombie = k.Proc.P_stat == 5 || k.Proc.P_flag&0x2000 != 0
	}
	if filepath.IsAbs(p.invoked) {
		p.path, _ = filepath.EvalSymlinks(p.invoked)
	}
	if p.path == "" {
		p.invoked = ""
	}
	return p
}

func sysctlString(name string) string {
	s, _ := unix.Sysctl(name)
	return s
}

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

// noCtty keeps a terminal the server or a hook opens from becoming its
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
