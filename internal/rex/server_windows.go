package rex

import (
	"errors"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// localTransport is how a client of the server's named pipe reaches it.
const localTransport = "named_pipe"

// listenLocal listens on the server's named pipe, which only the server's user
// may open, and, as go-winio makes pipes, no other machine. A server with
// administrator rights labels it High, so that only the user's programs
// with them may open it, as Rex's --elevated server admits: one without
// them would otherwise reach shells that have them. Its buffers
// let a write finish before the other end reads, as a socket's do: without
// them, a server closing a WebSocket while its client still writes waits
// on the client, which waits on it.
func listenLocal(pipe string) (net.Listener, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sd := "D:P(A;;GA;;;" + u.User.Sid.String() + ")"
	if windows.GetCurrentProcessToken().IsElevated() {
		sd += "S:(ML;;NWNR;;;HI)"
	}
	return winio.ListenPipe(pipe, &winio.PipeConfig{SecurityDescriptor: sd, InputBufferSize: 64 << 10, OutputBufferSize: 64 << 10})
}

// systemdListener is none: systemd is Linux's.
func systemdListener(string) (net.Listener, error) { return nil, nil }

// notifyReady does nothing: no service manager waits to hear.
func notifyReady() {}

// chmodSocket does nothing: a named pipe has no file mode, its access
// being set by listenLocal's security descriptor.
func chmodSocket(string, os.FileMode) error { return nil }

// LockFile takes an exclusive lock on f's first byte, failing at once if
// another process holds it. The lock lasts while f stays open.
func LockFile(f *os.File) error {
	var o windows.Overlapped
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &o)
}

// detached starts a process with no console, in a process group of its
// own and, when the job allows it, out of the caller's job, so the server
// outlives an app whose launcher kills its job on exit.
func detached() *syscall.SysProcAttr {
	flags := uint32(windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP)
	var job windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	// Asking to break away from a job that forbids it makes the start fail;
	// outside any job the query fails and nothing is added.
	if windows.QueryInformationJobObject(0, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&job)), uint32(unsafe.Sizeof(job)), nil) == nil &&
		job.BasicLimitInformation.LimitFlags&windows.JOB_OBJECT_LIMIT_BREAKAWAY_OK != 0 {
		flags |= windows.CREATE_BREAKAWAY_FROM_JOB
	}
	return &syscall.SysProcAttr{CreationFlags: flags}
}

var (
	kernel32                               = windows.NewLazySystemDLL("kernel32.dll")
	procGetPhysicallyInstalledSystemMemory = kernel32.NewProc("GetPhysicallyInstalledSystemMemory")
	procGetSystemPowerStatus               = kernel32.NewProc("GetSystemPowerStatus")
)

// hostInfo describes this machine, leaving what it cannot learn empty.
func hostInfo() HostInfo {
	var h HostInfo
	if u, err := user.Current(); err == nil {
		h.User = u.Username[strings.LastIndex(u.Username, `\`)+1:]
		h.Home = u.HomeDir
	}
	h.Name, _ = os.Hostname()
	const current = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	h.OS = regString(current, "ProductName")
	// Windows 11 still names itself Windows 10 in ProductName.
	if build, _ := strconv.Atoi(regString(current, "CurrentBuildNumber")); build >= 22000 {
		h.OS = strings.Replace(h.OS, "Windows 10", "Windows 11", 1)
	}
	if v := regString(current, "DisplayVersion"); v != "" {
		h.OS += " " + v
	}
	h.Chip = regString(`HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "ProcessorNameString")
	h.Model = regString(`HARDWARE\DESCRIPTION\System\BIOS`, "SystemProductName")
	if placeholder(h.Model) {
		h.Model = "Windows PC"
	}
	var kib uint64
	if r, _, _ := procGetPhysicallyInstalledSystemMemory.Call(uintptr(unsafe.Pointer(&kib))); r != 0 {
		h.Memory = kib * 1024
	}
	var power struct {
		ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag uint8
		BatteryLifeTime, BatteryFullLifeTime                            uint32
	}
	if r, _, _ := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&power))); r != 0 {
		// 128: no system battery; 255: status unknown.
		h.Portable = power.BatteryFlag != 128 && power.BatteryFlag != 255
	}
	return h
}

// regString is a trimmed string value under HKEY_LOCAL_MACHINE, "" when
// it cannot be read.
func regString(path, name string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

// placeholder reports whether model is one of the names boards without a
// real model give.
func placeholder(model string) bool {
	switch strings.ToLower(model) {
	case "", "system product name", "to be filled by o.e.m.", "default string", "not applicable", "none", "o.e.m.":
		return true
	}
	return false
}

// freeBytes is the space on the disk that holds path that the server
// may write to.
func freeBytes(path string) (int64, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &total, &free); err != nil {
		return 0, err
	}
	return int64(avail), nil
}

// socketOwner fails: tailscaled's LocalAPI is a named pipe here, with no
// owner's user ID. No listener asks, as Windows refuses those that would.
func socketOwner(string) (int, error) {
	return 0, errors.New("tailscaled socket ownership is unsupported on Windows")
}
