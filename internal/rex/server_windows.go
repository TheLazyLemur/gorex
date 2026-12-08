package rex

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"sync"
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

// dropAdminRights has attr start a process without this one's
// administrator rights, when it has them, as Rex starts a server from a
// terminal opened with Run as administrator: neither the server nor its
// shells then have them, and the account's programs without them reach it.
func dropAdminRights(attr *syscall.SysProcAttr) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil
	}
	tok, err := reducedToken()
	if err != nil {
		return fmt.Errorf("starting the server with reduced rights: %w", err)
	}
	attr.Token = syscall.Token(tok)
	return nil
}

// standardPrivileges are those a standard user's token holds, the only
// ones a reduced token keeps.
var standardPrivileges = []string{"SeShutdownPrivilege", "SeChangeNotifyPrivilege", "SeUndockPrivilege", "SeIncreaseWorkingSetPrivilege", "SeTimeZonePrivilege"}

// reducedToken is this process's token made a standard user's:
// Administrators for deny only, a standard user's privileges, Medium
// integrity, and the account as the owner and in the DACL of what it
// makes, as Administrators no longer is. It is made, not taken from the
// linked token, which an administrator without UAC's split token (as on
// CI) has none of, and which comes only for identification without
// SeTcbPrivilege. Made once and kept, for each server started.
var reducedToken = sync.OnceValues(func() (windows.Token, error) {
	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_ADJUST_DEFAULT, &self); err != nil {
		return 0, err
	}
	defer self.Close()
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return 0, err
	}
	var keep []windows.LUID
	for _, name := range standardPrivileges {
		var luid windows.LUID
		if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
			return 0, fmt.Errorf("looking up %s: %w", name, err)
		}
		keep = append(keep, luid)
	}
	privs, err := tokenInfo(self, windows.TokenPrivileges)
	if err != nil {
		return 0, err
	}
	var drop []windows.LUIDAndAttributes
	for _, p := range (*windows.Tokenprivileges)(unsafe.Pointer(&privs[0])).AllPrivileges() {
		if !slices.Contains(keep, p.Luid) {
			drop = append(drop, p)
		}
	}
	var dropped *windows.LUIDAndAttributes
	if len(drop) > 0 {
		dropped = &drop[0]
	}
	disable := windows.SIDAndAttributes{Sid: admins}
	var tok windows.Token
	if r, _, err := procCreateRestrictedToken.Call(uintptr(self), luaToken, 1, uintptr(unsafe.Pointer(&disable)),
		uintptr(len(drop)), uintptr(unsafe.Pointer(dropped)), 0, 0, uintptr(unsafe.Pointer(&tok))); r == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", err)
	}
	medium, err := windows.CreateWellKnownSid(windows.WinMediumLabelSid)
	if err != nil {
		tok.Close()
		return 0, err
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: medium, Attributes: windows.SE_GROUP_INTEGRITY}}
	user, err := self.GetTokenUser()
	if err != nil {
		tok.Close()
		return 0, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;" + user.User.Sid.String() + ")(A;;GA;;;SY)")
	if err != nil {
		tok.Close()
		return 0, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		tok.Close()
		return 0, err
	}
	owner := struct{ Owner *windows.SID }{user.User.Sid}
	defaultDACL := struct{ DefaultDacl *windows.ACL }{dacl}
	for _, set := range []struct {
		class uint32
		info  unsafe.Pointer
		size  uint32
	}{
		{windows.TokenIntegrityLevel, unsafe.Pointer(&label), label.Size()},
		{windows.TokenOwner, unsafe.Pointer(&owner), uint32(unsafe.Sizeof(owner))},
		{windows.TokenDefaultDacl, unsafe.Pointer(&defaultDACL), uint32(unsafe.Sizeof(defaultDACL))},
	} {
		if err := windows.SetTokenInformation(tok, set.class, (*byte)(set.info), set.size); err != nil {
			tok.Close()
			return 0, fmt.Errorf("SetTokenInformation(%d): %w", set.class, err)
		}
	}
	// A token Windows still counts elevated would start the server with
	// the rights it is meant to drop.
	if tok.IsElevated() {
		tok.Close()
		return 0, errors.New("token is elevated")
	}
	return tok, nil
})

// luaToken is CreateRestrictedToken's LUA_TOKEN: a token as UAC filters
// an administrator's.
const luaToken = 0x4

var procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

// tokenInfo is tok's information of class, in the layout Windows gives it.
func tokenInfo(tok windows.Token, class uint32) ([]byte, error) {
	var n uint32
	windows.GetTokenInformation(tok, class, nil, 0, &n)
	if n == 0 {
		return nil, fmt.Errorf("GetTokenInformation(%d) gave no size", class)
	}
	b := make([]byte, n)
	if err := windows.GetTokenInformation(tok, class, &b[0], n, &n); err != nil {
		return nil, fmt.Errorf("GetTokenInformation(%d): %w", class, err)
	}
	return b, nil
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
