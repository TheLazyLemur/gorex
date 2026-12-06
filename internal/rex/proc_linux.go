package rex

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// inspect reads what it can of the process pid from /proc.
func inspect(pid int) (p procInfo) {
	if pid <= 0 {
		return p
	}
	read := func(name string) ([]byte, error) { return os.ReadFile(fmt.Sprintf("/proc/%d/%s", pid, name)) }
	if b, err := read("comm"); err == nil {
		p.name = strings.TrimSpace(string(b))
	}
	if b, err := read("cmdline"); err == nil {
		p.args = strings.Split(string(bytes.TrimRight(b, "\x00")), "\x00")
	}
	if b, err := read("environ"); err == nil && len(b) > 0 {
		p.env = strings.Split(string(bytes.TrimRight(b, "\x00")), "\x00")
	}
	p.dir, _ = os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	p.path, _ = os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if p.path != "" {
		// As Rex names it: dash for a /bin/sh that is dash, not comm.
		p.name = filepath.Base(p.path)
		p.invoked = execFn(pid)
	}
	if b, err := read("stat"); err == nil {
		// The name in parentheses may hold anything, so fields start
		// after its last ")".
		f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
		if len(f) >= 2 {
			p.zombie = f[0] == "Z"
			p.ppid, _ = strconv.Atoi(f[1])
		}
	}
	return p
}

// execFn is the path a process's program was started through, before
// links were followed, as Rex reads it: AT_EXECFN of its auxiliary vector,
// a string in its memory; "" unless absolute.
func execFn(pid int) string {
	aux, err := os.ReadFile(fmt.Sprintf("/proc/%d/auxv", pid))
	if err != nil {
		return ""
	}
	const atExecfn, word = 31, strconv.IntSize / 8
	var addr uint64
	for i := 0; i+2*word <= len(aux); i += 2 * word {
		if readWord(aux[i:]) == atExecfn {
			addr = readWord(aux[i+word:])
			break
		}
	}
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if addr == 0 || err != nil {
		return ""
	}
	defer mem.Close()
	// Page by page, as the string may end where the stack does.
	var path []byte
	for len(path) < 4096 {
		buf := make([]byte, 4096-addr%4096)
		n, _ := mem.ReadAt(buf, int64(addr))
		if i := bytes.IndexByte(buf[:n], 0); i >= 0 {
			path = append(path, buf[:i]...)
			if filepath.IsAbs(string(path)) {
				return string(path)
			}
			return ""
		}
		if n < len(buf) {
			return ""
		}
		path, addr = append(path, buf...), addr+uint64(n)
	}
	return ""
}

// readWord reads a word of the machine's size in its byte order.
func readWord(b []byte) uint64 {
	if strconv.IntSize == 32 {
		return uint64(binary.NativeEndian.Uint32(b))
	}
	return binary.NativeEndian.Uint64(b)
}

// defaultLang is the LANG a terminal gets when the server has no locale,
// as Rex's on Linux: C.UTF-8, else en_US.UTF-8, whichever the system has
// compiled, else none.
// shortcut: a locale only in /usr/lib/locale/locale-archive is not seen (Rex's reading of the archive is unprobed); read the archive if a system without C.utf8 needs it.
func defaultLang() string {
	for _, l := range [][2]string{{"C.utf8", "C.UTF-8"}, {"en_US.utf8", "en_US.UTF-8"}} {
		if _, err := os.Stat(filepath.Join("/usr/lib/locale", l[0], "LC_CTYPE")); err == nil {
			return l[1]
		}
	}
	return ""
}

// machineID is the machine's own ID, systemd's or D-Bus's, "" when it has
// none.
func machineID() string {
	for _, f := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(f); err == nil && len(bytes.TrimSpace(b)) > 0 {
			return string(bytes.TrimSpace(b))
		}
	}
	return ""
}

// systemEnv is what /etc/environment sets, read anew for each terminal.
func systemEnv() []string {
	b, _ := os.ReadFile("/etc/environment")
	return parseEnvironment(string(b))
}

// envName is a variable's name as /etc/environment may set it.
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// parseEnvironment reads /etc/environment's NAME=value lines as Rex does:
// comments and lines that are not one are skipped, a leading export goes,
// a value's quotes go, or, unquoted, a comment after it; nothing is
// expanded.
// shortcut: an unquoted value with spaces but no comment is kept whole, unprobed against Rex.
func parseEnvironment(s string) []string {
	var out []string
	for line := range strings.Lines(s) {
		line = strings.TrimSpace(line)
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		name, value, ok := strings.Cut(line, "=")
		if !ok || !envName.MatchString(name) {
			continue
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		} else if i := strings.Index(value, " #"); i >= 0 {
			value = strings.TrimSpace(value[:i])
		}
		out = append(out, name+"="+value)
	}
	return out
}

// sysctlString and sysctlUint64 are macOS's alone.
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
	// As Rex's on Linux: an unbound client's address, "@".
	if a := uc.RemoteAddr(); a != nil {
		p.RemoteAddr = a.String()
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

// loopbackUID is the user who opened c, a connection to a loopback
// address, as the kernel's table of IPv4 TCP sockets has it.
func loopbackUID(c net.Conn) (int, error) {
	local, remote := c.LocalAddr().(*net.TCPAddr), c.RemoteAddr().(*net.TCPAddr)
	hex := func(a *net.TCPAddr) string {
		return fmt.Sprintf("%08X:%04X", binary.NativeEndian.Uint32(a.IP.To4()), a.Port)
	}
	// The peer's own socket: its local address is c's remote one.
	want := hex(remote) + " " + hex(local)
	b, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) > 7 && f[1]+" "+f[2] == want {
			return strconv.Atoi(f[7])
		}
	}
	return 0, fmt.Errorf("no socket of this machine's opened the connection from %s", remote)
}
