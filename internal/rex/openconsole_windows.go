package rex

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// openConsolePath is OpenConsole.exe beside the server's executable, empty
// when there is none. As Rex, a terminal's console is then that newer
// console host's, not Windows's own, which answers queries and redraws
// the screen in its own older way.
var openConsolePath = sync.OnceValue(func() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	path := filepath.Join(filepath.Dir(exe), "OpenConsole.exe")
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
})

// hostedConsole is a pseudo console OpenConsole.exe hosts. Its fields
// are laid out as the HPCON of Windows's own pseudo consoles, which
// CreateProcess reads through PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE.
type hostedConsole struct {
	signal    windows.Handle // our end of the pipe the host reads signals on
	reference windows.Handle // a reference to the host's console server
	process   windows.Handle // the host
}

// signalResize is the signal that sets a host's console's size.
const signalResize = 8

// startOpenConsole starts the console host at path, size big, reading
// typed input from in and writing what it shows to out.
func startOpenConsole(path string, size windows.Coord, in, out windows.Handle) (*hostedConsole, error) {
	server, err := openConDrv(`\Device\ConDrv\Server`, 0, windows.GENERIC_ALL, true, 0)
	if err != nil {
		return nil, fmt.Errorf("pty: opening ConDrv server: %w", err)
	}
	defer windows.CloseHandle(server)
	var sigR, sigW windows.Handle
	if err := windows.CreatePipe(&sigR, &sigW, nil, 0); err != nil {
		return nil, fmt.Errorf("pty: %w", err)
	}
	defer windows.CloseHandle(sigR)
	inherited := []windows.Handle{server, in, out, sigR}
	for _, h := range inherited[1:] {
		if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			windows.CloseHandle(sigW)
			return nil, fmt.Errorf("pty: %w", err)
		}
	}
	list, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		windows.CloseHandle(sigW)
		return nil, fmt.Errorf("pty: %w", err)
	}
	defer list.Delete()
	// Only these handles go to the host, whatever else is inheritable.
	if err := list.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&inherited[0]), uintptr(len(inherited))*unsafe.Sizeof(inherited[0])); err != nil {
		windows.CloseHandle(sigW)
		return nil, fmt.Errorf("pty: %w", err)
	}
	var si windows.StartupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si))
	si.ProcThreadAttributeList = list.List()
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput, si.StdErr = in, out, out
	cmdline, err := windows.UTF16PtrFromString(fmt.Sprintf(`"%s" --headless --textMeasurement graphemes --width %d --height %d --signal 0x%x --server 0x%x`,
		path, size.X, size.Y, sigR, server))
	if err != nil {
		windows.CloseHandle(sigW)
		return nil, err
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, cmdline, nil, nil, true, windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_NO_WINDOW,
		nil, nil, &si.StartupInfo, &pi); err != nil {
		windows.CloseHandle(sigW)
		return nil, fmt.Errorf("pty: starting %s: %w", path, err)
	}
	windows.CloseHandle(pi.Thread)
	ref, err := openConDrv(`\Reference`, server, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.SYNCHRONIZE, false, windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if err != nil {
		windows.CloseHandle(sigW)
		windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		return nil, fmt.Errorf("pty: opening ConDrv reference: %w", err)
	}
	return &hostedConsole{signal: sigW, reference: ref, process: pi.Process}, nil
}

// openConDrv opens name of the console driver, below root if it is not 0.
func openConDrv(name string, root windows.Handle, access uint32, inherit bool, options uint32) (windows.Handle, error) {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: root, ObjectName: n, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	if inherit {
		oa.Attributes |= windows.OBJ_INHERIT
	}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access, &oa, &iosb, nil, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.FILE_OPEN, options, 0, 0)
	return h, err
}

// send writes a signal, with its arguments, to the host.
func (c *hostedConsole) send(signal uint16, args ...uint16) error {
	b := make([]byte, 0, 2+2*len(args))
	for _, v := range append([]uint16{signal}, args...) {
		b = append(b, byte(v), byte(v>>8))
	}
	var n uint32
	return windows.WriteFile(c.signal, b, &n, nil)
}

// resize sets the host's console's size.
func (c *hostedConsole) resize(size windows.Coord) error {
	return c.send(signalResize, uint16(size.X), uint16(size.Y))
}

// close tells the host to end, which ends its programs, and waits for it.
func (c *hostedConsole) close() {
	windows.CloseHandle(c.signal)
	windows.CloseHandle(c.reference)
	windows.WaitForSingleObject(c.process, windows.INFINITE)
	windows.CloseHandle(c.process)
}
