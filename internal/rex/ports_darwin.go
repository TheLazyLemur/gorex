package rex

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

// From <sys/proc_info.h>: a struct proc_fdinfo is 8 bytes, the fd then
// its type, and a struct socket_fdinfo socketFDInfoSize, with a TCP
// socket's fields at these offsets.
const (
	procPidListFDs      = 1
	procPidFDSocketInfo = 3
	proxFDTypeSocket    = 2
	sockinfoTCP         = 2
	tcpsListen          = 1
	iniIPv6             = 2
	socketFDInfoSize    = 792
	soiKind             = 256
	insiLport           = 268
	insiVflag           = 288
	insiLaddr           = 312
	in6Ifindex          = 340
	tcpsiState          = 344
)

// terminalListeners lists the listening TCP sockets of the process pid,
// its descendants, and the processes whose controlling terminal is its,
// as Rex looks at them, and how complete the list is: ok, partial, or
// unsupported.
func terminalListeners(pid int) ([]heldPort, string) {
	procOnce.Do(loadLibproc)
	all, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil || procPidinfo == nil || procPidfdinfo == nil {
		return nil, "unsupported"
	}
	children := map[int][]int{}
	tty := int32(-1)
	for _, p := range all {
		children[int(p.Eproc.Ppid)] = append(children[int(p.Eproc.Ppid)], int(p.Proc.P_pid))
		if int(p.Proc.P_pid) == pid {
			tty = p.Eproc.Tdev
		}
	}
	in := family(pid, children)
	var out []heldPort
	status := "ok"
	for _, p := range all {
		const szomb, noDev = 5, -1
		if p.Proc.P_stat == szomb || !in[int(p.Proc.P_pid)] && (tty == noDev || p.Eproc.Tdev != tty) {
			continue
		}
		ls, ok := listenersOf(int(p.Proc.P_pid), p.Proc.P_starttime.Nano())
		// One that ended meanwhile has none, not some unseen.
		if !ok && processAlive(int(p.Proc.P_pid)) {
			status = "partial"
		}
		out = append(out, ls...)
	}
	return out, status
}

// listenersOf lists the listening TCP sockets of the process pid; false
// when its descriptors cannot be read, as another user's.
func listenersOf(pid int, started int64) ([]heldPort, bool) {
	n := procPidinfo(int32(pid), procPidListFDs, 0, nil, 0)
	if n <= 0 {
		return nil, false
	}
	// Room for descriptors opened since it was asked.
	fds := make([]byte, n+64*8)
	if n = procPidinfo(int32(pid), procPidListFDs, 0, unsafe.Pointer(&fds[0]), int32(len(fds))); n <= 0 {
		return nil, false
	}
	var out []heldPort
	si := make([]byte, socketFDInfoSize)
	for i := 0; i+8 <= int(n); i += 8 {
		if binary.LittleEndian.Uint32(fds[i+4:]) != proxFDTypeSocket {
			continue
		}
		fd := int32(binary.LittleEndian.Uint32(fds[i:]))
		if procPidfdinfo(int32(pid), fd, procPidFDSocketInfo, unsafe.Pointer(&si[0]), socketFDInfoSize) < socketFDInfoSize ||
			binary.LittleEndian.Uint32(si[soiKind:]) != sockinfoTCP || binary.LittleEndian.Uint32(si[tcpsiState:]) != tcpsListen {
			continue
		}
		var addr netip.Addr
		if si[insiVflag]&iniIPv6 != 0 {
			addr = netip.AddrFrom16([16]byte(si[insiLaddr : insiLaddr+16])).Unmap()
		} else {
			addr = netip.AddrFrom4([4]byte(si[insiLaddr+12 : insiLaddr+16]))
		}
		if addr.Is6() && addr.IsLinkLocalUnicast() {
			addr = addr.WithZone(strconv.Itoa(int(binary.LittleEndian.Uint16(si[in6Ifindex:]))))
		}
		// insi_lport holds the port in network order.
		port := int(binary.BigEndian.Uint16(si[insiLport:]))
		out = append(out, heldPort{addr: addr, port: port, pid: pid, started: started})
	}
	return out, true
}
