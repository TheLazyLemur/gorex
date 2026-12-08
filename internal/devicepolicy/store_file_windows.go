package devicepolicy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// fileStore is a policy file only Administrators, SYSTEM and
// TrustedInstaller may own or write, in a directory only they may, as
// Rex checks one: the file opened without following a reparse point,
// then checked as opened.
type fileStore struct {
	path string
	// err is why path could not be found.
	err error
}

func (f fileStore) kind() string     { return "file" }
func (f fileStore) location() string { return f.path }

// fileWrites are the rights that let an account change a file or
// directory, or what is in a directory.
const fileWrites = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES |
	fileDeleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL

// fileDeleteChild is FILE_DELETE_CHILD, which x/sys/windows lacks.
const fileDeleteChild = 0x40

func (f fileStore) read() ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	p, err := windows.UTF16PtrFromString(f.path)
	if err != nil {
		return nil, fmt.Errorf("opening the file %s: %w", f.path, err)
	}
	// Backup semantics, so that a directory in its place opens and is
	// refused as one rather than as access denied.
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	switch {
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		return nil, nil
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return nil, fmt.Errorf("this account cannot read the file %s (to fix, give Users read access to it)", f.path)
	case err != nil:
		// Unconfirmed: Rex's binary has "opening the file: %w", not
		// which file.
		return nil, fmt.Errorf("opening the file %s: %w", f.path, err)
	}
	file := os.NewFile(uintptr(h), f.path)
	defer file.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, fmt.Errorf("opening the file %s: %w", f.path, err)
	}
	switch {
	// Unconfirmed: Rex has "%s is a symbolic link" but not whether a
	// junction or other reparse point gets it too. Any is refused here,
	// as none is a plain file an administrator wrote.
	case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return nil, fmt.Errorf("%s is a symbolic link", f.path)
	case info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
		return nil, fmt.Errorf("%s is not a regular file", f.path)
	}
	if err := checkFile(h, "file", f.path); err != nil {
		return nil, err
	}
	// The directory as the file's path reaches it, as the unix store
	// checks it. Unconfirmed that Rex checks it: its messages take a
	// "%s %s" for what is checked, which "directory" fits.
	dir := filepath.Dir(f.path)
	d, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, fmt.Errorf("checking the directory %s: %w", dir, err)
	}
	dh, err := windows.CreateFile(d, windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, fmt.Errorf("checking the directory %s: %w", dir, err)
	}
	defer windows.CloseHandle(dh)
	if err := checkFile(dh, "directory", dir); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("reading the file %s: %w", f.path, err)
	}
	if len(b) > maxSize {
		return nil, fmt.Errorf("the policy is larger than %d bytes", maxSize)
	}
	return b, nil
}

// checkFile is why the file or directory what at path, open as h,
// cannot be trusted.
func checkFile(h windows.Handle, what, path string) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("reading the security of the %s %s: %w", what, path, err)
	}
	return checkSecurity(sd, what, path, fileWrites, fmt.Sprintf(`run: icacls "%s" /setowner Administrators`, path),
		func(sid string) string { return fmt.Sprintf(`run: icacls "%s" /remove *%s`, path, sid) })
}
