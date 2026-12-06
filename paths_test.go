package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

// TestTypedPath checks that Insert Path quotes what a shell would read
// otherwise, keeps ~/ where the shell expands it, and ends a folder in a
// slash.
func TestTypedPath(t *testing.T) {
	// given
	// ... a plain path, a name that would run a command, a folder under ~, and a quote
	paths := []struct {
		typed string
		dir   bool
	}{{"src/main.go", false}, {"$(touch x) y", false}, {"~/my notes", true}, {"it's", false}}

	// when
	// ... each is typed
	var got []string
	for _, p := range paths {
		got = append(got, typedPath(p.typed, p.dir))
	}

	// then
	// ... the plain one is as it was, the others quoted
	want := []string{"src/main.go", `'$(touch x) y'`, `~/'my notes/'`, `'it'\''s'`}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("typed %q, want %q", got, want)
	}
}

// TestInsertPath checks that Insert Path… types the path chosen, quoted,
// at the focused pane's cursor, and lists it first among the recent
// paths the next time.
func TestInsertPath(t *testing.T) {
	// given
	// ... a file named "my file.txt" in the pane's folder, and a shell waiting
	a, tt := newTestApp(t)
	t.Cleanup(func() { prefs.RecentPaths = nil })
	home, _ := os.UserHomeDir()
	if err := os.WriteFile(filepath.Join(home, "my file.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })

	// when
	// ... Insert Path… opens, takes "my fi", and the file is chosen; then it opens again
	run(a, "pane.insert_path", nil)
	a.paletteQuery = "my fi"
	choose(t, a, "my file.txt")
	run(a, "pane.insert_path", nil)
	first := a.paletteItems()[0]

	// then
	// ... the shell got the quoted name, and the file is the first recent path
	waitFor(t, tt, "the typed path", func() bool { return strings.Contains(p.term.Text(), "'my file.txt'") })
	if first.title != "my file.txt" || first.group != "Recent" {
		t.Errorf("first row %+v", first)
	}
}

// TestGoToDirectory checks that Go to Directory… lists the folders of
// the folder typed, files left out, and opens a tab in the one chosen.
func TestGoToDirectory(t *testing.T) {
	// given
	// ... a folder holding a folder named deep and a file named note
	a, tt := newTestApp(t)
	home, _ := os.UserHomeDir()
	if err := os.MkdirAll(filepath.Join(home, "proj", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "proj", "note"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	// when
	// ... Go to Directory… opens and takes "~/proj/", then deep is chosen
	run(a, "pane.go_to_directory", nil)
	a.paletteQuery = "~/proj/"
	listed := strings.Join(titles(a), ",")
	choose(t, a, "deep")

	// then
	// ... it listed the folder itself and deep, and a second tab's shell runs in deep
	if listed != filepath.Join("~", "proj")+",deep" || len(a.tabs) != 2 {
		t.Errorf("listed %q; %d tabs", listed, len(a.tabs))
	}
	waitFor(t, tt, "the new tab's shell in deep", func() bool {
		a.refreshInfos()
		return strings.HasSuffix(a.tab().Focus.info.Dir, filepath.Join("proj", "deep"))
	})
}

// TestPathKeys checks the keys of the path palettes: Tab completes Go to
// Directory's query to the folder chosen, ⌥↩ copies the folder's path,
// and ⌘⌫ forgets Insert Path's recent path.
func TestPathKeys(t *testing.T) {
	// given
	// ... a folder named proj, which Insert Path typed before
	a, tt := newTestApp(t)
	t.Cleanup(func() { prefs.RecentPaths = nil })
	home, _ := os.UserHomeDir()
	if err := os.MkdirAll(filepath.Join(home, "proj"), 0o755); err != nil {
		t.Fatal(err)
	}
	rememberPath(filepath.Join(home, "proj"))

	// when
	// ... Go to Directory… takes "pro" and Tab, then ⌥↩; Insert Path… takes ⌘⌫
	run(a, "pane.go_to_directory", nil)
	tt.Frame()
	tt.Type("pro")
	tt.Frame()
	tt.Key(0, ui.KeyTab)
	tt.Frame()
	completed := a.paletteQuery
	tt.Key(ui.Alt, ui.KeyEnter)
	tt.Frame()
	run(a, "pane.insert_path", nil)
	tt.Frame()
	tt.Frame() // the field takes the focus
	tt.Key(ui.Super, ui.KeyBackspace)
	tt.Frame()

	// then
	// ... the query became proj/, its path was copied, and no recent path is left
	// (copied as the pane names its folder, /tmp's real /private/tmp once the shell has said so)
	copied, _ := filepath.EvalSymlinks(tt.Clipboard())
	want, _ := filepath.EvalSymlinks(filepath.Join(home, "proj"))
	if completed != "proj/" || copied != want || len(prefs.RecentPaths) != 0 {
		t.Errorf("completed %q, copied %q, recent %q", completed, tt.Clipboard(), prefs.RecentPaths)
	}
}
