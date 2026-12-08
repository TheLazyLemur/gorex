package devicepolicy

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// registryStore is the policy Group Policy or Intune sets: the string
// value RexDevicePolicy of a key only Administrators, SYSTEM and
// TrustedInstaller may own or write, as Rex checks it.
type registryStore struct {
	root registry.Key
	// name is how root is written, and path the key below it.
	name, path string
}

const registryValue = "RexDevicePolicy"

// registryWrites are the rights that let an account change a key.
const registryWrites = windows.KEY_SET_VALUE | windows.KEY_CREATE_SUB_KEY | windows.KEY_CREATE_LINK | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL

func (r registryStore) kind() string     { return "registry" }
func (r registryStore) key() string      { return r.name + `\` + r.path }
func (r registryStore) location() string { return r.key() + `\` + registryValue }

func (r registryStore) read() ([]byte, error) {
	k, err := registry.OpenKey(r.root, r.path, registry.QUERY_VALUE|windows.READ_CONTROL|registry.WOW64_64KEY)
	switch {
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		return nil, nil
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return nil, fmt.Errorf("this account cannot read the registry key %s (to fix, give Users read access to it)", r.key())
	case err != nil:
		return nil, fmt.Errorf("opening the registry key %s: %w", r.key(), err)
	}
	defer k.Close()
	n, typ, err := k.GetValue(registryValue, nil)
	switch {
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
		return nil, nil
	case err != nil && !errors.Is(err, registry.ErrShortBuffer):
		return nil, fmt.Errorf("reading the registry value: %w", err)
	}
	// The key's security first: a key others may write is not trusted
	// whatever it holds.
	sd, err := windows.GetSecurityInfo(windows.Handle(k), windows.SE_REGISTRY_KEY, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("reading the security of the registry key %s: %w", r.key(), err)
	}
	reg := map[string]string{"HKLM": "HKEY_LOCAL_MACHINE", "HKCU": "HKEY_CURRENT_USER"}[r.name] + `\` + r.path
	const ps = "run in an elevated PowerShell: $p = 'Registry::%s'; $a = Get-Acl $p; "
	if err := checkSecurity(sd, "registry key", r.key(), registryWrites,
		fmt.Sprintf(ps+"$a.SetOwner([Security.Principal.NTAccount]'Administrators'); Set-Acl $p $a", reg),
		func(sid string) string {
			return fmt.Sprintf(ps+"$a.PurgeAccessRules([Security.Principal.SecurityIdentifier]'%s'); Set-Acl $p $a", reg, sid)
		}); err != nil {
		return nil, err
	}
	if typ != registry.SZ && typ != registry.MULTI_SZ {
		return nil, fmt.Errorf("the registry value has the type %s, but it must be REG_SZ or REG_MULTI_SZ", registryType(typ))
	}
	// UTF-16, with room for its terminator.
	if n > 2*(maxSize+1) {
		return nil, fmt.Errorf("the registry value is %d bytes, which is larger than any policy Rex accepts (a policy can be at most %d bytes)", n, maxSize)
	}
	var text string
	if typ == registry.SZ {
		text, _, err = k.GetStringValue(registryValue)
	} else {
		var lines []string
		lines, _, err = k.GetStringsValue(registryValue)
		text = strings.Join(lines, "\n")
	}
	switch {
	case errors.Is(err, registry.ErrShortBuffer) || errors.Is(err, registry.ErrUnexpectedType):
		return nil, errors.New("the registry value kept changing size while Rex read it")
	case err != nil:
		return nil, fmt.Errorf("reading the registry value: %w", err)
	case len(text) > maxSize:
		return nil, fmt.Errorf("the policy is larger than %d bytes", maxSize)
	}
	return []byte(text), nil
}

// checkSecurity is why what ("file", "directory" or "registry key")
// name, with the security sd, cannot be trusted: its owner, or an
// account its access list gives any of writes, is not an
// administrator's. setOwner and remove are the fixes Rex gives.
func checkSecurity(sd *windows.SECURITY_DESCRIPTOR, what, name string, writes windows.ACCESS_MASK, setOwner string, remove func(sid string) string) error {
	owner, _, err := sd.Owner()
	if err == nil && owner == nil {
		err = errors.New("it has none")
	}
	if err != nil {
		return fmt.Errorf("reading the owner of the %s %s: %w", what, name, err)
	}
	if !administrative(owner) {
		return fmt.Errorf("the %s %s is owned by %s, but must be owned by Administrators, SYSTEM or TrustedInstaller (to fix, %s)", what, name, accountName(owner), setOwner)
	}
	dacl, _, err := sd.DACL()
	// DACL reports a descriptor without one as ERROR_OBJECT_NOT_FOUND; a
	// NULL one has no error. Either lets everyone in.
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || err == nil && dacl == nil {
		return fmt.Errorf("the %s %s has no access list, which lets everyone write it", what, name)
	}
	if err != nil {
		return fmt.Errorf("reading the access list of the %s %s: %w", what, name, err)
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("reading the access list of the %s %s: %w", what, name, err)
		}
		// An entry only its children inherit does not reach it.
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Mask&writes == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !administrative(sid) {
			return fmt.Errorf("the %s %s lets %s write it, but only Administrators, SYSTEM and TrustedInstaller may (to fix, %s)", what, name, accountName(sid), remove(sid.String()))
		}
	}
	return nil
}

// trustedInstaller is the Windows Modules Installer service's account.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// administrative is whether sid is Administrators, SYSTEM or
// TrustedInstaller.
func administrative(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.String() == trustedInstaller
}

// accountName is sid's account, as DOMAIN\name, else the SID.
func accountName(sid *windows.SID) string {
	name, domain, _, err := sid.LookupAccount("")
	switch {
	case err != nil:
		return sid.String()
	case domain == "":
		return name
	}
	return domain + `\` + name
}

// registryType is a registry value's type, as REG_ names it.
func registryType(t uint32) string {
	names := map[uint32]string{registry.NONE: "REG_NONE", registry.EXPAND_SZ: "REG_EXPAND_SZ", registry.BINARY: "REG_BINARY", registry.DWORD: "REG_DWORD",
		registry.DWORD_BIG_ENDIAN: "REG_DWORD_BIG_ENDIAN", registry.LINK: "REG_LINK", registry.QWORD: "REG_QWORD"}
	if n, ok := names[t]; ok {
		return n
	}
	return fmt.Sprintf("%d", t)
}
