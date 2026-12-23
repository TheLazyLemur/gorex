package rexlua

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// rex.fs reads, lists and writes files. Its functions return nil and
// "PATH: why" for a failure of the disk, and raise for a wrong argument.

func init() {
	bodies["rex.fs.exists"] = (*run).fsExists
	bodies["rex.fs.home_dir"] = (*run).fsHomeDir
	bodies["rex.fs.list"] = (*run).fsList
	bodies["rex.fs.mkdir"] = (*run).fsMkdir
	bodies["rex.fs.read"] = (*run).fsRead
	bodies["rex.fs.realpath"] = (*run).fsRealpath
	bodies["rex.fs.remove"] = (*run).fsRemove
	bodies["rex.fs.script_dir"] = (*run).fsScriptDir
	bodies["rex.fs.stat"] = (*run).fsStat
	bodies["rex.fs.symlink"] = (*run).fsSymlink
	bodies["rex.fs.write"] = (*run).fsWrite
}

// fsString is argument n of rex.fs.fn, a string that is not empty when
// it is a path, which is checked first, as Rex's are, and raised for.
func fsString(L *lua.LState, fn string, n int, name string) string {
	v, ok := L.Get(n).(lua.LString)
	if !ok {
		L.RaiseError("rex.fs.%s: %s must be a string, not a %s", fn, name, L.Get(n).Type())
	}
	if name != "data" && v == "" {
		L.RaiseError("rex.fs.%s: %s must not be empty", fn, name)
	}
	return string(v)
}

// fsOptions is the options table of rex.fs.fn at argument n, nil where
// it is not one, as Rex's ignores any other, saying once for a place in
// the script of the names it has that fn does not know.
func (r *run) fsOptions(L *lua.LState, fn string, n int, known ...string) *lua.LTable {
	t, ok := L.Get(n).(*lua.LTable)
	if !ok {
		return nil
	}
	var unknown []string
	t.ForEach(func(k, _ lua.LValue) {
		if !slices.Contains(known, k.String()) {
			unknown = append(unknown, fmt.Sprintf("%q", k.String()))
		}
	})
	if len(unknown) == 0 {
		return t
	}
	slices.Sort(unknown)
	msg := "option " + unknown[0] + " is not supported by this version of Rex and was ignored"
	if len(unknown) > 1 {
		msg = "options " + strings.Join(unknown, ", ") + " are not supported by this version of Rex and were ignored"
	}
	place := r.where(L)
	if !r.fsWarned[place] {
		if r.fsWarned == nil {
			r.fsWarned = map[string]bool{}
		}
		r.fsWarned[place] = true
		r.warn(place, "rex.fs."+fn+": "+msg)
	}
	return t
}

// fsFail returns nil and why err, of an operation on path, as Rex says it.
func fsFail(L *lua.LState, path string, err error) int {
	var why string
	switch {
	case errors.Is(err, fs.ErrNotExist):
		why = "not found"
	case errors.Is(err, errNotDir):
		why = "not a directory"
	case errors.Is(err, errNotEmpty):
		why = "not empty"
	case errors.Is(err, fs.ErrExist):
		why = "already exists"
	default:
		// The system's own words, as the error ends in them.
		why = err.Error()
		for inner := errors.Unwrap(err); inner != nil; inner = errors.Unwrap(inner) {
			why = inner.Error()
		}
	}
	return fsRefuse(L, path, why)
}

// fsRefuse returns nil and "path: why".
func fsRefuse(L *lua.LState, path, why string) int {
	L.Push(lua.LNil)
	L.Push(lua.LString(path + ": " + why))
	return 2
}

// fsKind is what a file is called: file, directory, link or other.
func fsKind(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return "link"
	case m.IsDir():
		return "directory"
	case m.IsRegular():
		return "file"
	}
	return "other"
}

func (r *run) fsExists(L *lua.LState) int {
	path := fsString(L, "exists", 1, "path")
	r.fsOptions(L, "exists", 2)
	_, err := os.Stat(path)
	switch {
	case err == nil:
		L.Push(lua.LTrue)
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, errNotDir):
		L.Push(lua.LFalse)
	default:
		return fsFail(L, path, err)
	}
	return 1
}

func (r *run) fsHomeDir(L *lua.LState) int {
	home, err := os.UserHomeDir()
	if err != nil {
		L.RaiseError("rex.fs.home_dir: %v", err)
	}
	L.Push(lua.LString(home))
	return 1
}

// fsScriptDir is the directory of the file whose Lua called it: a script,
// the configuration file, or a module or file it loaded, but not Lua made
// of a string, nor a call from a function of Go such as pcall.
func (r *run) fsScriptDir(L *lua.LState) int {
	if caller, ok := L.GetStack(1); ok {
		if _, err := L.GetInfo("S", caller, lua.LNil); err != nil {
			L.RaiseError("rex.fs.script_dir: %v", err)
		}
		if caller.What != "G" && r.files[caller.Source] {
			dir, err := filepath.Abs(filepath.Dir(caller.Source))
			if err != nil {
				L.RaiseError("rex.fs.script_dir: %v", err)
			}
			L.Push(lua.LString(dir))
			return 1
		}
	}
	L.Push(lua.LNil)
	return 1
}

func (r *run) fsList(L *lua.LState) int {
	path := fsString(L, "list", 1, "path")
	r.fsOptions(L, "list", 2)
	// Statted first: opening a fifo waits for a writer.
	info, err := os.Stat(path)
	if err != nil {
		return fsFail(L, path, err)
	}
	if !info.IsDir() {
		return fsRefuse(L, path, "not a directory")
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return fsFail(L, path, err)
	}
	list := L.CreateTable(len(entries), 0)
	for _, e := range entries {
		item := L.CreateTable(0, 3)
		kind := fsKind(linkMode(filepath.Join(path, e.Name()), e.Type()))
		if kind == "link" {
			// A link is called what it leads to, and a dangling one a link.
			item.RawSetString("link", lua.LTrue)
			if target, err := os.Stat(filepath.Join(path, e.Name())); err == nil {
				kind = fsKind(target.Mode())
			}
		}
		item.RawSetString("name", lua.LString(e.Name()))
		item.RawSetString("kind", lua.LString(kind))
		list.Append(item)
	}
	L.Push(list)
	return 1
}

func (r *run) fsStat(L *lua.LState) int {
	path := fsString(L, "stat", 1, "path")
	opts := r.fsOptions(L, "stat", 2, "follow")
	stat := os.Stat
	if opts != nil && opts.RawGetString("follow") == lua.LFalse {
		stat = os.Lstat
	}
	info, err := stat(path)
	if err != nil {
		return fsFail(L, path, err)
	}
	t := L.CreateTable(0, 4)
	t.RawSetString("kind", lua.LString(fsKind(linkMode(path, info.Mode()))))
	t.RawSetString("size", lua.LNumber(info.Size()))
	t.RawSetString("mtime", lua.LNumber(float64(info.ModTime().UnixNano())/float64(time.Second)))
	t.RawSetString("executable", lua.LBool(info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0))
	L.Push(t)
	return 1
}

func (r *run) fsRead(L *lua.LState) int {
	path := fsString(L, "read", 1, "path")
	r.fsOptions(L, "read", 2)
	// Statted first: opening a fifo waits for a writer.
	info, err := os.Stat(path)
	if err != nil {
		return fsFail(L, path, err)
	}
	if info.IsDir() {
		return fsRefuse(L, path, "is a directory")
	}
	if !info.Mode().IsRegular() {
		return fsRefuse(L, path, "not a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fsFail(L, path, err)
	}
	L.Push(lua.LString(data))
	return 1
}

func (r *run) fsWrite(L *lua.LState) int {
	path := fsString(L, "write", 1, "path")
	data := fsString(L, "write", 2, "data")
	r.fsOptions(L, "write", 3)
	// A link is written through, but not one that leads nowhere, which
	// would make its target.
	info, err := os.Stat(path)
	exists := err == nil
	target, perm := path, fs.FileMode(0o644)
	switch {
	case err == nil && info.IsDir():
		return fsRefuse(L, path, "is a directory")
	case err == nil && !info.Mode().IsRegular():
		return fsRefuse(L, path, "not a regular file")
	case err == nil:
		// The file is replaced, as Rex does, not written over: a hard link
		// to it keeps its text, and a failed write loses none of it. Its
		// mode stays, but for the bits that set a user or group.
		perm = info.Mode().Perm()
		if target, err = realpath(path); err != nil {
			return fsFail(L, path, err)
		}
		// Refused as a file that cannot be written is, first.
		f, err := os.OpenFile(target, os.O_WRONLY, 0)
		if err != nil {
			return fsFail(L, path, err)
		}
		f.Close()
	default:
		if _, lerr := os.Lstat(path); lerr == nil {
			// A link, which Stat could not follow.
			if _, lerr = realpath(path); lerr != nil {
				err = lerr
			}
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				return fsRefuse(L, path, "is a link that leads nowhere")
			}
			return fsFail(L, path, err)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return fsFail(L, path, err)
		}
	}
	if err := replaceFile(target, []byte(data), perm, exists); err != nil {
		return fsFail(L, path, err)
	}
	L.Push(lua.LTrue)
	return 1
}

// replaceFile writes data to a new file beside path and renames it over
// path, which is made with mode perm exactly when it is there already,
// and otherwise under the umask.
func replaceFile(path string, data []byte, perm fs.FileMode, exists bool) error {
	tmp := fmt.Sprintf("%s.%d.tmp", path, time.Now().UnixNano())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil && exists {
		err = f.Chmod(perm)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

func (r *run) fsRealpath(L *lua.LState) int {
	path := fsString(L, "realpath", 1, "path")
	r.fsOptions(L, "realpath", 2)
	abs := path
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return fsFail(L, path, err)
		}
		abs = wd + string(filepath.Separator) + path
	}
	real, err := realpath(abs)
	if err != nil {
		return fsFail(L, path, err)
	}
	L.Push(lua.LString(real))
	return 1
}

func (r *run) fsMkdir(L *lua.LState) int {
	path := fsString(L, "mkdir", 1, "path")
	opts := r.fsOptions(L, "mkdir", 2, "exclusive")
	exclusive := opts != nil && lua.LVAsBool(opts.RawGetString("exclusive"))
	dir := path
	if exclusive {
		// Its parents may be there already, but not the directory.
		dir = filepath.Dir(filepath.Clean(path))
		for up := dir; ; up = filepath.Dir(up) {
			_, err := os.Stat(up)
			if err == nil || up == filepath.Dir(up) {
				break
			}
			if !errors.Is(err, fs.ErrNotExist) && !(runtime.GOOS == "windows" && errors.Is(err, errNotDir)) {
				return fsFail(L, path, err)
			}
		}
	}
	err := os.MkdirAll(dir, 0o755)
	if errors.Is(err, fs.ErrExist) {
		// MkdirAll goes through a link, so only one that leads nowhere is in the way.
		return fsRefuse(L, path, "is a link that leads nowhere")
	}
	if err == nil && exclusive {
		err = os.Mkdir(filepath.Clean(path), 0o755)
	}
	if errors.Is(err, syscall.ENOTDIR) {
		return fsRefuse(L, path, "not a directory")
	}
	if err != nil {
		return fsFail(L, path, err)
	}
	L.Push(lua.LTrue)
	return 1
}

func (r *run) fsSymlink(L *lua.LState) int {
	path := fsString(L, "symlink", 2, "path")
	target := fsString(L, "symlink", 1, "target")
	r.fsOptions(L, "symlink", 3)
	if err := os.Symlink(target, path); err != nil {
		if _, there := os.Lstat(path); there == nil {
			// Windows denies access to a junction there.
			err = fs.ErrExist
		}
		return fsFail(L, path, err)
	}
	L.Push(lua.LTrue)
	return 1
}

// fsRemove removes a file, a link itself or an empty directory, and has
// done when there is none.
func (r *run) fsRemove(L *lua.LState) int {
	path := fsString(L, "remove", 1, "path")
	r.fsOptions(L, "remove", 2)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
		return fsFail(L, path, err)
	}
	L.Push(lua.LTrue)
	return 1
}
