package rex

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetExtendedTcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// terminalListeners lists the listening TCP sockets of the process pid
// and its descendants, as Rex looks at them, and how complete the list
// is: ok, or unsupported when Windows will not give its tables.
// shortcut: a descendant is found by its parent's PID, which Windows
// reuses, so a process an earlier holder of a PID started may be counted;
// check creation times, as newestChild does, if that is ever seen.
func terminalListeners(pid int) ([]heldPort, string) {
	children := map[int][]int{}
	for parent, cs := range processTree().children {
		for _, c := range cs {
			children[int(parent)] = append(children[int(parent)], int(c))
		}
	}
	in := family(pid, children)
	var out []heldPort
	for _, af := range []uint32{windows.AF_INET, windows.AF_INET6} {
		rows, err := tcpListeners(af)
		if err != nil {
			return nil, "unsupported"
		}
		for _, h := range rows {
			if in[h.pid] {
				h.started, _ = started(uint32(h.pid))
				out = append(out, h)
			}
		}
	}
	return out, "ok"
}

// tcpListeners reads Windows' table of listening TCP sockets of family
// af, with the process that owns each.
func tcpListeners(af uint32) ([]heldPort, error) {
	const ownerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	var size uint32
	var buf []byte
	for {
		var p uintptr
		if len(buf) > 0 {
			p = uintptr(unsafe.Pointer(&buf[0]))
		}
		r, _, _ := procGetExtendedTcpTable.Call(p, uintptr(unsafe.Pointer(&size)), 0, uintptr(af), ownerPIDListener, 0)
		if r == 0 {
			break
		}
		if windows.Errno(r) != windows.ERROR_INSUFFICIENT_BUFFER {
			return nil, windows.Errno(r)
		}
		buf = make([]byte, size)
	}
	if len(buf) < 4 {
		return nil, nil
	}
	// MIB_TCPROW_OWNER_PID: state, address, port, remote address and
	// port, pid. MIB_TCP6ROW_OWNER_PID: address, scope, port, remote
	// address, scope and port, state, pid. Ports are in network order.
	rowSize, addrAt, portAt, pidAt := 24, 4, 8, 20
	if af == windows.AF_INET6 {
		rowSize, addrAt, portAt, pidAt = 56, 0, 20, 52
	}
	n := int(binary.LittleEndian.Uint32(buf))
	var out []heldPort
	for i := range n {
		row := buf[4+i*rowSize:][:rowSize]
		var addr netip.Addr
		if af == windows.AF_INET {
			addr = netip.AddrFrom4([4]byte(row[addrAt:]))
		} else {
			addr = netip.AddrFrom16([16]byte(row[addrAt:])).Unmap()
		}
		out = append(out, heldPort{addr: addr, port: int(binary.BigEndian.Uint16(row[portAt:])), pid: int(binary.LittleEndian.Uint32(row[pidAt:]))})
	}
	return out, nil
}
