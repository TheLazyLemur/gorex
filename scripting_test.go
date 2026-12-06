package main

import (
	"path/filepath"
	"testing"
)

// TestOpenFolders checks that a folder opened with the app, or sent to
// New GoRex Tab at Folder, opens a tab there, and that New GoRex Session
// at Folder opens a session there that the window shows.
func TestOpenFolders(t *testing.T) {
	// given
	// ... a folder, and a window with one tab; the folder made first, so
	// that it goes after the server, whose shells keep it in use, which
	// Windows will not remove
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	a, tt := newTestApp(t)
	first := a.session

	// when
	// ... the folder is opened as a tab, then as a session
	tabErr := a.openFolders([]string{dir}, false)
	sessionErr := a.openFolders([]string{dir}, true)

	// then
	// ... the first session has a second tab there, and the window shows a new session whose tab is there
	waitFor(t, tt, "the first session's second tab at the folder", func() bool {
		tabs, _ := a.sessionTabs(first)
		return len(tabs) == 2 && tabs[1].Focus != nil && tabs[1].Focus.startDir == dir
	})
	if tabErr != nil || sessionErr != nil || a.session == first || len(a.tabs) != 1 || a.tab().Focus.startDir != dir {
		t.Errorf("tab: %v; session: %v, shows %s with %d tabs at %s", tabErr, sessionErr, a.session, len(a.tabs), a.tab().Focus.startDir)
	}
}

// TestSettingsLink checks that a settings link opens Settings at the
// page it names, or at the page of the group it names, marked.
func TestSettingsLink(t *testing.T) {
	// given
	// ... a window, without Settings open
	a, _ := newTestApp(t)

	// when
	// ... a link to the Server page, then one to the Terminal page's Cursor group, opens
	a.openAppLink("gorex://settings/server")
	page := a.settings.page
	a.openAppLink("gorex://settings/terminal/cursor")

	// then
	// ... Settings showed the Server page, then the Terminal page with the cursor's settings marked
	if w := a.settings; page != "server" || w.page != "terminal" || w.mark != "terminal.cursor" {
		t.Errorf("pages %q then %q, marked %q", page, w.page, w.mark)
	}
}
