package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/egoist/mygo/plugins/terminal"
)

// TestPathsAt checks the files a ⌘-click looks for at a cell (mygo's
// terminal.PathsAt): a line and column taken off as path:12:3 and
// path#L12C3 give them, the dots of a path ending in .. kept before the
// sentence's are taken off, brackets around a path dropped and its own
// kept, a diff's b/ dropped, a quoted name with spaces whole, and nothing
// on a row running docker.
func TestPathsAt(t *testing.T) {
	cases := []struct {
		row  string
		at   string // the text clicked, from its first rune
		want []terminal.Path
	}{
		{"main.go:12:3: undefined", "main.go", []terminal.Path{{Path: "main.go", Line: 12, Column: 3}}},
		{"see src/app.ts#L12C3-L14", "src", []terminal.Path{{Path: "src/app.ts", Line: 12, Column: 3}}},
		{"cd ../..", "../..", []terminal.Path{{Path: "../.."}, {Path: "../"}}},
		{"(see app/[slug]/page.tsx).", "app", []terminal.Path{{Path: "app/[slug]/page.tsx)."}, {Path: "app/[slug]/page.tsx"}}},
		{"+++ b/internal/x.go", "b/", []terminal.Path{{Path: "b/internal/x.go"}, {Path: "internal/x.go"}}},
		{`open "My Notes.txt" now`, "Notes", []terminal.Path{{Path: "My Notes.txt"}}},
		{"docker run notes.txt", "notes", nil},
	}
	for _, c := range cases {
		// given
		// ... a row and the rune clicked
		text := []rune(c.row)
		at := len([]rune(c.row[:strings.Index(c.row, c.at)]))

		// when
		// ... the paths there are found
		got := terminal.PathsAt(text, at)

		// then
		// ... the ones wanted are among them, in that order, and there are none without them
		wanted := slices.DeleteFunc(slices.Clone(got), func(p terminal.Path) bool { return !slices.Contains(c.want, p) })
		if !slices.Equal(wanted, c.want) || len(got) > 0 != (len(c.want) > 0) {
			t.Errorf("%q at %q: %v, want %v among them", c.row, c.at, got, c.want)
		}
	}
}
