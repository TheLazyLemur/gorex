//go:build !windows

package devicepolicy

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// fileStore is a policy file only owner, root but in tests, may write,
// in a directory only it may write, as Rex checks one: the file opened
// without following a link, then checked as opened.
type fileStore struct {
	path  string
	owner uint32
}

func (f fileStore) kind() string     { return "file" }
func (f fileStore) location() string { return f.path }

func (f fileStore) read() ([]byte, error) {
	// O_NONBLOCK, so that a FIFO in its place does not hang the read.
	file, err := os.OpenFile(f.path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR):
		return nil, nil
	// FreeBSD refuses a link with EMLINK, the others with ELOOP.
	case errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK):
		return nil, fmt.Errorf(`the file %s is a symbolic link, but it must be a regular file (copy the file into place instead. On NixOS, give its environment.etc entry a mode, such as "0644", so that NixOS copies the file instead of linking it)`, f.path)
	case errors.Is(err, fs.ErrPermission):
		return nil, fmt.Errorf(`this account cannot read the file %s (to fix, make it readable by everyone: sudo chmod 0644 %q)`, f.path, f.path)
	case err != nil:
		return nil, fmt.Errorf("the file %s cannot be read (%v)", f.path, err)
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("the file %s cannot be read (%v)", f.path, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("the file %s is not a regular file (its type is %s)", f.path, st.Mode().Type())
	}
	if err := f.check("file", f.path, st); err != nil {
		return nil, err
	}
	dir := filepath.Dir(f.path)
	dst, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("the directory %s cannot be read (%v)", dir, err)
	}
	if err := f.check("directory", dir, dst); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("the file %s cannot be read (%v)", f.path, err)
	}
	if len(b) > maxSize {
		return nil, fmt.Errorf("the policy is larger than %d bytes", maxSize)
	}
	return b, nil
}

// check is why a file or directory others could change cannot be
// trusted: its owner first, then its mode.
func (f fileStore) check(what, path string, st fs.FileInfo) error {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("the %s %s has no owner this account can see", what, path)
	}
	if sys.Uid != f.owner {
		return fmt.Errorf("the %s %s is owned by uid %d, but must be owned by root (to fix, run: sudo chown root %q)", what, path, sys.Uid, path)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("the %s %s has mode %04o, which lets its group or other users write it (to fix, run: sudo chmod go-w %q)", what, path, st.Mode().Perm(), path)
	}
	return nil
}
