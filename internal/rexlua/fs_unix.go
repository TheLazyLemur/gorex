//go:build !windows

package rexlua

import (
	"io/fs"
	"path/filepath"
	"syscall"
)

// errNotDir is a path that goes through or ends as a directory at what is
// none, and errNotEmpty a directory to remove that holds something.
const (
	errNotDir   = syscall.ENOTDIR
	errNotEmpty = syscall.ENOTEMPTY
)

// linkMode is the mode m of the file at path, not followed.
func linkMode(_ string, m fs.FileMode) fs.FileMode { return m }

// realpath is path with its links followed.
func realpath(path string) (string, error) { return filepath.EvalSymlinks(path) }
