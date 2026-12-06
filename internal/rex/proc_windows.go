package rex

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// inspect reports what Windows will tell about process pid. An elevated
// process refuses memory reads, so it is opened again for its name alone.
func inspect(pid int) (p procInfo) {
	if pid <= 0 {
		return p
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		if h, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid)); err != nil {
			return p
		}
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
		// As Rex: a Windows program is invoked by its image's path.
		p.path = windows.UTF16ToString(buf[:n])
		p.name, p.invoked = exeName(p.path), p.path
	}
	p.user = accountOf(h)
	p.args = processArgs(h)
	var info processBasicInformation
	if windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil) == nil {
		p.ppid = int(info.InheritedFromUniqueProcessID)
		p.dir, p.env = processParams(h, info.PebBaseAddress)
	}
	return p
}

// accountOf is DOMAIN\name of the account the process behind h runs as,
// empty when it cannot be read.
func accountOf(h windows.Handle) string {
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) != nil {
		return ""
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return ""
	}
	name, domain, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		return ""
	}
	return domain + `\` + name
}

// exeName is path's last element without a trailing .exe, in any case.
func exeName(path string) string {
	base := filepath.Base(path)
	if ext := filepath.Ext(base); strings.EqualFold(ext, ".exe") {
		return base[:len(base)-len(ext)]
	}
	return base
}

// unicodeString is Windows's UNICODE_STRING. Buffer is an address in
// another process, so it is kept as a number, not a Go pointer.
type unicodeString struct {
	Length, MaximumLength uint16 // in bytes
	Buffer                uintptr
}

// processArgs is the argument vector of the process behind h, nil when
// it cannot be read.
func processArgs(h windows.Handle) []string {
	args, err := windows.DecomposeCommandLine(processCommandLine(h))
	if err != nil || len(args) == 0 {
		return nil
	}
	return args
}

// processCommandLine is the command line of the process behind h, as it
// was started; "" when it cannot be read.
func processCommandLine(h windows.Handle) string {
	buf := make([]byte, 4096)
	for {
		var need uint32
		err := windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)), &need)
		if err == nil {
			break
		}
		if err != windows.STATUS_INFO_LENGTH_MISMATCH || int(need) <= len(buf) || need >= 1<<20 {
			return ""
		}
		buf = make([]byte, need)
	}
	head := int(unsafe.Sizeof(unicodeString{}))
	if len(buf) < head {
		return ""
	}
	s := (*unicodeString)(unsafe.Pointer(&buf[0]))
	if s.Length == 0 || head+int(s.Length) > len(buf) {
		return ""
	}
	return windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[head])), s.Length/2))
}

// processBasicInformation is Windows's PROCESS_BASIC_INFORMATION with
// every member a plain number, as its addresses belong to another process.
type processBasicInformation struct {
	ExitStatus                   uintptr
	PebBaseAddress               uintptr
	AffinityMask                 uintptr
	BasePriority                 uintptr
	UniqueProcessID              uintptr
	InheritedFromUniqueProcessID uintptr
}

// processParams are the working directory and environment of the process
// behind h, read from its PEB at peb; empty when they cannot be read.
func processParams(h windows.Handle, peb uintptr) (dir string, env []string) {
	// A 32-bit process keeps 32-bit structures elsewhere: not worth reading.
	var wow bool
	if windows.IsWow64Process(h, &wow) != nil || wow || peb == 0 {
		return "", nil
	}
	read := func(at uintptr, to unsafe.Pointer, size uintptr) bool {
		return windows.ReadProcessMemory(h, at, (*byte)(to), size, nil) == nil
	}
	var params uintptr
	if !read(peb+unsafe.Offsetof(windows.PEB{}.ProcessParameters), unsafe.Pointer(&params), unsafe.Sizeof(params)) || params == 0 {
		return "", nil
	}
	// CurrentDirectory is a CURDIR, which opens with its path's UNICODE_STRING.
	var cwd unicodeString
	if read(params+unsafe.Offsetof(windows.RTL_USER_PROCESS_PARAMETERS{}.CurrentDirectory), unsafe.Pointer(&cwd), unsafe.Sizeof(cwd)) && cwd.Length > 0 {
		text := make([]uint16, cwd.Length/2)
		if read(cwd.Buffer, unsafe.Pointer(&text[0]), uintptr(len(text))*2) {
			dir = windows.UTF16ToString(text)
			// Windows ends the directory with a backslash; a drive root keeps it.
			if len(dir) > 3 {
				dir = strings.TrimSuffix(dir, `\`)
			}
		}
	}
	// The environment is NUL-terminated entries, then a NUL.
	var block, size uintptr
	if read(params+unsafe.Offsetof(windows.RTL_USER_PROCESS_PARAMETERS{}.Environment), unsafe.Pointer(&block), unsafe.Sizeof(block)) &&
		read(params+unsafe.Offsetof(windows.RTL_USER_PROCESS_PARAMETERS{}.EnvironmentSize), unsafe.Pointer(&size), unsafe.Sizeof(size)) &&
		block != 0 && size >= 2 && size < 1<<20 {
		text := make([]uint16, size/2)
		if read(block, unsafe.Pointer(&text[0]), uintptr(len(text))*2) {
			for _, kv := range strings.Split(string(utf16.Decode(text)), "\x00") {
				if kv == "" {
					break
				}
				env = append(env, kv)
			}
		}
	}
	return dir, env
}

// procTree is one snapshot of the system's processes.
type procTree struct {
	children map[uint32][]uint32 // parent PID -> child PIDs
	name     map[uint32]string   // PID -> executable file name, such as cmd.exe
}

// procTreeCache is processTree's last snapshot and when it was taken.
var procTreeCache struct {
	sync.Mutex
	at   time.Time
	tree procTree
}

// processTree snapshots every process. A snapshot is reused for 100 ms,
// so listing many sessions' foregrounds walks the system once.
func processTree() procTree {
	procTreeCache.Lock()
	defer procTreeCache.Unlock()
	if !procTreeCache.at.IsZero() && time.Since(procTreeCache.at) < 100*time.Millisecond {
		return procTreeCache.tree
	}
	t := procTree{children: map[uint32][]uint32{}, name: map[uint32]string{}}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return t
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		t.name[e.ProcessID] = windows.UTF16ToString(e.ExeFile[:])
		// The System Idle Process (PID 0) names itself as its parent.
		if e.ParentProcessID != e.ProcessID {
			t.children[e.ParentProcessID] = append(t.children[e.ParentProcessID], e.ProcessID)
		}
	}
	procTreeCache.at, procTreeCache.tree = time.Now(), t
	return t
}

// newestChild is parent's most recently created child, or 0. Windows
// reuses PIDs, so a process older than parent that names parent's PID
// as its own parent belonged to an earlier process and is skipped.
func (t procTree) newestChild(parent uint32) uint32 {
	born, ok := started(parent)
	if !ok {
		return 0
	}
	var newest uint32
	latest := born
	for _, c := range t.children[parent] {
		if at, ok := started(c); ok && at >= latest {
			newest, latest = c, at
		}
	}
	return newest
}

// started is when pid was created, in 100 ns units.
func started(pid uint32) (int64, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) != nil {
		return 0, false
	}
	return created.Nanoseconds() / 100, true
}

// peerPrincipal is who is at the other end of a connection to the
// server's named pipe: the process the pipe names, and its account.
func peerPrincipal(c net.Conn) principal {
	// The pipe's own name is its remote address, as Rex has it.
	p := principal{Kind: "windows_peer", Transport: "named_pipe", Display: "unknown", RemoteAddr: c.RemoteAddr().String()}
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		panic("rex: a connection that is not to the server's named pipe")
	}
	var pid uint32
	if windows.GetNamedPipeClientProcessId(windows.Handle(f.Fd()), &pid) != nil {
		return p
	}
	n := int(pid)
	p.PID = &n
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return p
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) != nil {
		return p
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return p
	}
	// Rex shows a Windows peer by its SID, not its account's name.
	p.SID, p.Display = u.User.Sid.String(), u.User.Sid.String()
	return p
}

// uidOf is 0 on Windows, which has no Unix user IDs.
func uidOf(int) int { return 0 }

var (
	procAttachConsole = kernel32.NewProc("AttachConsole")
	procFreeConsole   = kernel32.NewProc("FreeConsole")
)

// openTerminalOf opens the console of the process pid for writing, as
// Rex's hook does: it leaves its own console, when it has one, for pid's.
func openTerminalOf(pid int) (*os.File, error) {
	procFreeConsole.Call()
	if ok, _, err := procAttachConsole.Call(uintptr(pid)); ok == 0 {
		return nil, err
	}
	return os.OpenFile("CONOUT$", os.O_WRONLY, 0)
}

// ctimeOf is when a file last changed: Windows keeps no ctime, so
// its modification time.
func ctimeOf(fi os.FileInfo) time.Time { return fi.ModTime() }

// defaultLang is the LANG a terminal gets when the server has no locale.
func defaultLang() string { return "en_US.UTF-8" }

// machineID is the machine's own ID; none on Windows, whose profiles are
// not shared as a Unix home is.
func machineID() string { return "" }

// systemEnv is what the system sets for every login; Rex reads none here.
func systemEnv() []string { return nil }
