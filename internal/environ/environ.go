// Package environ finds programs by name in a PATH, as Rex does.
package environ

import (
	"iter"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Find gives the programs called name in the directories of path, PATH's
// value, in the order they are looked for; a relative directory counts
// for nothing. pathext is PATHEXT's value, Windows's.
func Find(name, path, pathext string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, dir := range dirs(path) {
			if !filepath.IsAbs(dir) {
				continue
			}
			for _, f := range files(name, pathext) {
				f = filepath.Join(dir, f)
				st, err := os.Stat(f)
				if err != nil || !st.Mode().IsRegular() || runtime.GOOS != "windows" && st.Mode()&0o111 == 0 {
					continue
				}
				if !yield(f) {
					return
				}
			}
		}
	}
}

// dirs are path's directories. On Windows quotes keep the semicolons
// between them, and after that every semicolon parts, so that a stray
// quote hides nothing.
func dirs(path string) []string {
	dirs := filepath.SplitList(path)
	if runtime.GOOS == "windows" && strings.Contains(path, `"`) {
		dirs = append(dirs, strings.Split(strings.ReplaceAll(path, `"`, ""), ";")...)
	}
	return dirs
}

// files are the files name stands for in a directory: on Windows name
// itself when it ends in one of pathext's extensions, else name with each
// of them, in lower case, however the file on disk is spelt.
func files(name, pathext string) []string {
	if runtime.GOOS != "windows" {
		return []string{name}
	}
	if strings.Trim(pathext, "; ") == "" {
		pathext = ".com;.exe;.bat;.cmd"
	}
	var files []string
	for _, ext := range strings.Split(strings.ToLower(pathext), ";") {
		if ext = strings.TrimSpace(ext); ext == "" {
			continue
		}
		ext = "." + strings.TrimPrefix(ext, ".")
		if strings.EqualFold(filepath.Ext(name), ext) {
			return []string{name}
		}
		files = append(files, name+ext)
	}
	return files
}
