package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPreviewables checks that Quick Look finds the web links and the
// files a pane's text names, a path's line number left off, and leaves
// out folders and names of nothing.
func TestPreviewables(t *testing.T) {
	// given
	// ... a folder holding main.go and docs/, and a text naming them, a web link, a missing file and main.go again
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), nil, 0o644)
	os.Mkdir(filepath.Join(dir, "docs"), 0o755)
	text := "see https://example.com/a?b=1.\nmain.go:12:3: undefined (docs) missing.txt\n\"main.go\""

	// when
	// ... Quick Look reads it from the folder
	got := previewables(text, dir)

	// then
	// ... it finds the link and main.go, once
	want := []string{"https://example.com/a?b=1", filepath.Join(dir, "main.go")}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("found %q, want %q", got, want)
	}
}

// TestQuickLookNothing checks that Quick Look says so when the pane
// shows neither a file nor a web link.
func TestQuickLookNothing(t *testing.T) {
	// given
	// ... a pane at its prompt in an empty folder
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })

	// when
	// ... Quick Look runs
	run(a, "client.quick_look", nil)

	// then
	// ... a notice says there is nothing to preview
	if a.notice == nil || a.notice.title != "Nothing to preview" {
		t.Errorf("notice %+v", a.notice)
	}
}
