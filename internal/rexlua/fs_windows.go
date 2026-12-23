package rexlua

import (
	"io/fs"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// errNotDir is a path that goes through or ends as a directory at what is
// none, and errNotEmpty a directory to remove that holds something.
const (
	errNotDir   = windows.ERROR_DIRECTORY
	errNotEmpty = windows.ERROR_DIR_NOT_EMPTY
)

// linkMode is the mode m of the file at path, not followed, with a
// junction as the link it is: Go calls it irregular.
func linkMode(path string, m fs.FileMode) fs.FileMode {
	if m&fs.ModeIrregular != 0 {
		if _, err := os.Readlink(path); err == nil {
			return fs.ModeSymlink
		}
	}
	return m
}

// realpath is path with its links followed, junctions among them, which
// filepath.EvalSymlinks leaves.
func realpath(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", err
	}
	real := windows.UTF16ToString(buf[:n])
	if share, ok := strings.CutPrefix(real, `\\?\UNC\`); ok {
		return `\\` + share, nil
	}
	return strings.TrimPrefix(real, `\\?\`), nil
}
