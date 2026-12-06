package rex

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

// terminalListeners lists the listening TCP sockets of the process pid,
// its descendants, and the processes whose controlling terminal is its,
// as Rex looks at them, and how complete the list is: ok, partial, or
// unsupported.
func terminalListeners(pid int) ([]heldPort, string) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, "unsupported"
	}
	type proc struct {
		tty     int
		started int64
	}
	procs := map[int]proc{}
	children := map[int][]int{}
	for _, e := range ents {
		n, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", n))
		if err != nil {
			continue
		}
		// Fields start after the name's last ")": state, ppid, pgrp,
		// session, tty_nr, and starttime the 20th.
		f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
		if len(f) < 20 || f[0] == "Z" {
			continue
		}
		ppid, _ := strconv.Atoi(f[1])
		tty, _ := strconv.Atoi(f[4])
		started, _ := strconv.ParseInt(f[19], 10, 64)
		procs[n] = proc{tty, started}
		children[ppid] = append(children[ppid], n)
	}
	in := family(pid, children)
	tty := procs[pid].tty
	// The processes holding each socket, by its inode.
	sockets := map[string][]heldPort{}
	status := "ok"
	for n, p := range procs {
		if !in[n] && (tty == 0 || p.tty != tty) {
			continue
		}
		fds, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", n))
		if err != nil {
			// One that ended meanwhile has none, not some unseen.
			if processAlive(n) {
				status = "partial"
			}
			continue
		}
		for _, fd := range fds {
			link, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", n, fd.Name()))
			if inode, ok := strings.CutPrefix(link, "socket:["); ok {
				inode = strings.TrimSuffix(inode, "]")
				sockets[inode] = append(sockets[inode], heldPort{pid: n, started: p.started})
			}
		}
	}
	var out []heldPort
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, _ := os.ReadFile(table)
		for _, line := range strings.Split(string(b), "\n") {
			// sl, local_address, rem_address, st, …, inode the 10th; st 0A is LISTEN.
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != "0A" {
				continue
			}
			addr, port, ok := parseProcAddr(f[1])
			for _, h := range sockets[f[9]] {
				if ok {
					h.addr, h.port = addr, port
					out = append(out, h)
				}
			}
		}
	}
	return out, status
}

// parseProcAddr parses a local_address of /proc/net/tcp or tcp6: the
// address's 32-bit words in hex, each in the host's order, then a colon
// and the port in hex.
// shortcut: little-endian hosts only, and a link-local address has no
// zone, which these tables leave out; read them by netlink if either
// matters.
func parseProcAddr(s string) (netip.Addr, int, bool) {
	a, p, _ := strings.Cut(s, ":")
	raw, err := hex.DecodeString(a)
	port, perr := strconv.ParseUint(p, 16, 16)
	if err != nil || perr != nil || len(raw) != 4 && len(raw) != 16 {
		return netip.Addr{}, 0, false
	}
	for i := 0; i < len(raw); i += 4 {
		slices.Reverse(raw[i : i+4])
	}
	addr, _ := netip.AddrFromSlice(raw)
	return addr.Unmap(), int(port), true
}
