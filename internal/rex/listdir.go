//go:build darwin || freebsd || linux || windows

package rex

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

type listDirIn struct {
	Path   string `json:"path,omitempty" jsonschema:"The directory to list: an absolute path, ~ or a path under ~/ for the home directory, or a path relative to the working directory of the terminal's foreground process. Empty lists that working directory."`
	Prefix string `json:"prefix,omitempty" jsonschema:"Keep only entries whose names start with this text, ignoring case."`
	Limit  int    `json:"limit,omitempty" jsonschema:"The most entries to return. Zero, negative, or left out means 2000."`
	Files  bool   `json:"files,omitempty" jsonschema:"Include entries that aren't directories, and mark each with file set to true."`
}

type listDirOut struct {
	Path      string     `json:"path" jsonschema:"The directory that was listed, as an absolute path, even when it couldn't be read."`
	Home      string     `json:"home" jsonschema:"The home directory of the terminal's program."`
	Status    string     `json:"status" jsonschema:"Whether the directory could be read: ok, missing, not_dir, or denied."`
	Entries   []dirEntry `json:"entries" jsonschema:"The matching entries, hidden ones included, in the order the filesystem returns them. Empty unless status is ok."`
	Truncated bool       `json:"truncated" jsonschema:"True if some matching entries were left out because the listing reached limit."`
}

type dirEntry struct {
	Name    string `json:"name" jsonschema:"The entry's name within the directory."`
	Symlink bool   `json:"symlink,omitempty" jsonschema:"True if the entry is a symbolic link; a link that leads nowhere is left out."`
	File    bool   `json:"file,omitempty" jsonschema:"True if the entry isn't a directory, or is a link to something that isn't. Only set when the request sets files."`
}

// terminalListDir lists a directory's subdirectories, and its files when
// asked, for a client to complete a path. A relative path is from the
// foreground process's working directory, or the home directory once the
// program has exited. On Windows, as in Rex, /C:/x is C:\x and a path
// rooted without a drive, \x or /x, is on the drive a relative path is
// from.
func (s *Server) terminalListDir(_ *ctrl, b *block, in listDirIn) (listDirOut, error) {
	out := listDirOut{Home: b.home(), Status: "ok", Entries: []dirEntry{}}
	p, dir := in.Path, out.Home
	if d, _, _ := b.dir(); d != "" {
		dir = d
	}
	if runtime.GOOS == "windows" && len(p) >= 3 && p[0] == '/' && 'A' <= p[1]&^0x20 && p[1]&^0x20 <= 'Z' && p[2] == ':' && (len(p) == 3 || os.IsPathSeparator(p[3])) {
		p = p[1:3] + `\` + p[3:]
	}
	switch {
	case p == "~" || len(p) > 1 && p[0] == '~' && os.IsPathSeparator(p[1]):
		out.Path = filepath.Join(out.Home, p[1:])
	case filepath.IsAbs(p):
		out.Path = filepath.Clean(p)
	case p != "" && os.IsPathSeparator(p[0]):
		out.Path = filepath.Join(filepath.VolumeName(dir), p)
	default:
		out.Path = filepath.Join(dir, p)
	}
	if in.Limit <= 0 {
		in.Limit = 2000
	}
	f, err := os.Open(out.Path)
	var ents []os.DirEntry
	if err == nil {
		// A File's ReadDir, unlike os.ReadDir, keeps the filesystem's order.
		ents, err = f.ReadDir(-1)
		f.Close()
	}
	switch {
	case errors.Is(err, os.ErrNotExist) || runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(123)): // ERROR_INVALID_NAME
		// Windows says a path through a file is missing, where Rex says
		// not_dir: the nearest thing there tells them apart.
		at := out.Path
		fi, err := os.Stat(at)
		for err != nil && filepath.Dir(at) != at {
			at = filepath.Dir(at)
			fi, err = os.Stat(at)
		}
		out.Status = "missing"
		if err == nil && !fi.IsDir() {
			out.Status = "not_dir"
		}
	case errors.Is(err, syscall.ENOTDIR):
		out.Status = "not_dir"
	case errors.Is(err, os.ErrPermission):
		out.Status = "denied"
	case err != nil:
		return out, apiErr(CodeInternal, "%v", err)
	}
	for _, e := range ents {
		d := dirEntry{Name: e.Name(), Symlink: e.Type()&os.ModeSymlink != 0, File: !e.IsDir()}
		if d.Symlink {
			fi, err := os.Stat(filepath.Join(out.Path, d.Name))
			if err != nil {
				continue
			}
			d.File = !fi.IsDir()
		}
		if d.File && !in.Files || !strings.HasPrefix(strings.ToLower(d.Name), strings.ToLower(in.Prefix)) {
			continue
		}
		if len(out.Entries) == in.Limit {
			out.Truncated = true
			break
		}
		out.Entries = append(out.Entries, d)
	}
	return out, nil
}
