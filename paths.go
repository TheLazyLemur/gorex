package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/egoist/mygo/ui"
)

// pathEntry is a file or folder Go to Directory or Insert Path lists:
// typed is the path as the query spells it, path the whole of it.
type pathEntry struct {
	typed, path, name string
	dir               bool
}

// listPaths lists what a query names from base, as a path completes: the
// folder up to the query's last slash, relative to base unless the query
// starts at / or ~, and its entries whose names hold the rest, in order,
// folders alone when dirsOnly. Names starting with a dot show only once
// the rest does, and names holding control characters never, as Rex's
// Insert Path refuses them. why says why a list is empty.
func listPaths(base, query string, dirsOnly bool) (dir string, entries []pathEntry, why string) {
	typedDir, rest := "", query
	if i := strings.LastIndexByte(query, '/'); i >= 0 {
		typedDir, rest = query[:i+1], query[i+1:]
	}
	if query == "~" {
		typedDir, rest = "~/", ""
	}
	dir = expandPath(base, typedDir)
	list, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, fs.ErrPermission):
		return dir, nil, "GoRex may not look into " + shortDir(dir)
	case errors.Is(err, fs.ErrNotExist):
		return dir, nil, "No folder " + shortDir(dir)
	case err != nil:
		if st, serr := os.Stat(dir); serr == nil && !st.IsDir() {
			return dir, nil, shortDir(dir) + " is not a folder"
		}
		return dir, nil, err.Error()
	}
	q := strings.ToLower(rest)
	for _, e := range list {
		name := e.Name()
		isDir := e.IsDir()
		if e.Type()&fs.ModeSymlink != 0 {
			st, err := os.Stat(filepath.Join(dir, name))
			isDir = err == nil && st.IsDir()
		}
		if dirsOnly && !isDir || strings.HasPrefix(name, ".") && !strings.HasPrefix(rest, ".") ||
			strings.ContainsFunc(name, unicode.IsControl) || !fuzzy(strings.ToLower(name), q) {
			continue
		}
		entries = append(entries, pathEntry{typed: typedDir + name, path: filepath.Join(dir, name), name: name, dir: isDir})
	}
	if len(entries) == 0 && rest != "" {
		why = "Nothing named " + rest + " in " + shortDir(dir)
	}
	return dir, entries, why
}

// expandPath is a typed path made whole: from base, or from the home for
// one starting with ~.
func expandPath(base, typed string) string {
	home, _ := os.UserHomeDir()
	switch {
	case typed == "~" || strings.HasPrefix(typed, "~/"):
		return filepath.Join(home, typed[1:])
	case filepath.IsAbs(typed):
		return filepath.Clean(typed)
	}
	return filepath.Join(base, typed)
}

// shellQuote is s as a POSIX shell reads it back: as it is when it holds
// nothing the shell treats specially, else in single quotes.
func shellQuote(s string) string {
	if s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)) || strings.ContainsRune("_@%+=:,./-", r))
	}) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// typedPath is a path as Insert Path types it: shell quoted, a leading ~/
// left outside the quotes so that the shell expands it, and a folder's
// ending in a slash.
func typedPath(typed string, dir bool) string {
	if dir {
		typed = strings.TrimSuffix(typed, "/") + "/"
	}
	if rest, ok := strings.CutPrefix(typed, "~/"); ok {
		if rest == "" {
			return "~/"
		}
		return "~/" + shellQuote(rest)
	}
	return shellQuote(typed)
}

// maxRecentPaths is how many paths Insert Path remembers.
const maxRecentPaths = 30

// rememberPath puts a path first among Insert Path's recent ones.
func rememberPath(path string) {
	prefs.RecentPaths = slices.DeleteFunc(prefs.RecentPaths, func(p string) bool { return p == path })
	prefs.RecentPaths = slices.Insert(prefs.RecentPaths, 0, path)
	prefs.RecentPaths = prefs.RecentPaths[:min(len(prefs.RecentPaths), maxRecentPaths)]
	saveSettings()
}

// forgetPath takes a path out of Insert Path's recent ones.
func forgetPath(path string) {
	prefs.RecentPaths = slices.DeleteFunc(prefs.RecentPaths, func(p string) bool { return p == path })
	saveSettings()
}

// pathItems are Go to Directory's or Insert Path's rows for the query,
// from the focused pane's directory: Go to Directory's the folder typed
// and the folders in it, Insert Path's the recent paths that match, then
// the files and folders in the folder typed.
func (a *App) pathItems(match func(string) bool) []paletteItem {
	base := a.currentDir()
	insert := a.paletteFor == paletteInsertPath
	dir, entries, why := listPaths(base, a.paletteQuery, !insert)
	a.paletteWhy = ""
	var items []paletteItem
	if insert && on(prefs.ShowRecentPaths) && !strings.Contains(a.paletteQuery, "/") {
		for _, p := range prefs.RecentPaths {
			if st, err := os.Stat(p); err == nil && match(p) {
				items = append(items, paletteItem{title: filepath.Base(p), detail: shortDir(filepath.Dir(p)), group: "Recent", glyph: pathGlyph(st.IsDir()), path: p,
					run: func() { a.insertPath(p, typedPath(p, st.IsDir())) }})
			}
		}
	}
	if rest := a.paletteQuery[strings.LastIndexByte(a.paletteQuery, '/')+1:]; !insert && (rest == "" || rest == "~") {
		items = append(items, paletteItem{title: shortDir(dir), detail: "this folder", group: shortDir(dir), glyph: "folder-open", path: dir,
			run: func() { a.goToDirectory(dir) }})
	}
	for _, e := range entries {
		it := paletteItem{title: e.name, group: shortDir(dir), glyph: pathGlyph(e.dir), path: e.path, complete: e.typed}
		if e.dir {
			it.complete += "/"
		}
		if insert {
			it.run = func() { a.insertPath(e.path, typedPath(e.typed, e.dir)) }
		} else {
			it.run = func() { a.goToDirectory(e.path) }
		}
		items = append(items, it)
	}
	if len(items) == 0 {
		a.paletteWhy = why
	}
	return items
}

func pathGlyph(dir bool) string {
	if dir {
		return "folder-open"
	}
	return "file-code"
}

// goToDirectory opens a tab in a folder, as Go to Directory does.
func (a *App) goToDirectory(dir string) { a.newTab(dir) }

// insertPath types a path at the focused pane's cursor, as Insert Path
// does, and remembers it.
func (a *App) insertPath(path, typed string) {
	t := a.tab()
	if t == nil || t.Focus == nil || t.Focus.term == nil {
		return
	}
	t.Focus.term.Send([]byte(typed))
	rememberPath(path)
	a.focusReq = t.Focus
}

// pathKeys are the keys of Go to Directory's and Insert Path's field: Tab
// completes the query to the row chosen, ⌥↩ copies a folder's path and
// closes Go to Directory, and ⌘⌫, which the field would take to edit,
// forgets a recent path of Insert Path's.
func (a *App) pathKeys(c *ui.Context, in ui.Element, items []paletteItem) {
	if a.paletteFor != paletteDirectory && a.paletteFor != paletteInsertPath || len(items) == 0 {
		return
	}
	it := items[min(a.paletteSel, len(items)-1)]
	switch {
	case c.Shortcut(0, ui.KeyTab) && it.complete != "":
		a.paletteQuery, a.paletteSel = it.complete, 0
	case a.paletteFor == paletteDirectory && c.Shortcut(ui.Alt, ui.KeyEnter):
		a.paletteOpen = false
		a.services.WriteClipboard(it.path)
	}
	if a.paletteFor == paletteInsertPath && it.group == "Recent" {
		in.HandleInput(func(ev ui.InputEvent) bool {
			if ev.Kind != ui.InputKeyDown || ev.Mods != ui.Super || ev.Key != ui.KeyBackspace {
				return false
			}
			forgetPath(it.path)
			c.Invalidate()
			return true
		})
	}
}
