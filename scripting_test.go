package main

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/egoist/mygo"
)

// script runs an AppleScript command as macOS hands it to the app, and
// returns what the script gets.
func script(a *App, c mygo.ScriptCommand) (result any, err error) {
	called := false
	a.scriptCommand(c, func(r any, e error) { result, err, called = r, e, true })
	a.runPosted()
	if !called {
		err = errors.New("the command did not answer")
	}
	return result, err
}

// TestScriptObjects checks that a script lists the sessions by ID and
// name, the current session, this Mac among the hosts, and the actions
// that take no arguments by name, title and group.
func TestScriptObjects(t *testing.T) {
	// given
	// ... a window on a session
	a, tt := newTestApp(t)
	waitFor(t, tt, "the session's name", func() bool { ss := a.worldSessions(); return len(ss) == 1 && ss[0].Label != "" })
	label := a.worldSessions()[0].Label

	// when
	// ... a script asks for the sessions, the current session, the hosts and the actions
	sessions := a.scriptValue(nil, "scriptSessions").([]mygo.ScriptObject)
	name := a.scriptValue(&sessions[0], "name")
	current := a.scriptValue(nil, "scriptCurrentSession")
	hosts := a.scriptValue(nil, "scriptHosts").([]mygo.ScriptObject)
	host := a.scriptValue(&hosts[0], "name")
	acts := a.scriptValue(nil, "scriptActions").([]mygo.ScriptObject)
	split := mygo.ScriptObject{Class: scriptAction, ID: "pane.split.right"}
	title, group := a.scriptValue(&split, "name"), a.scriptValue(&split, "category")

	// then
	// ... each answers as the app shows it, and Send Key, which takes a key, is not an action to perform
	if len(sessions) != 1 || sessions[0].ID != a.session || name != label || current != (mygo.ScriptObject{Class: scriptSession, ID: a.session}) ||
		host != "This Mac" || !slices.Contains(acts, split) || title != "Split Pane Right" || group != "Pane" ||
		slices.Contains(acts, mygo.ScriptObject{Class: scriptAction, ID: "pane.send_key"}) {
		t.Errorf("sessions %v named %v, current %v, first host %v, split titled %v in %v", sessions, name, current, host, title, group)
	}
}

// TestScriptRunCommand checks that run command opens a tab at the folder
// in the shown session, selected, its shell running the command line and
// staying.
func TestScriptRunCommand(t *testing.T) {
	// given
	// ... a window with one tab
	a, tt := newTestApp(t)
	dir := t.TempDir()

	// when
	// ... a script runs a command line at a folder
	result, err := script(a, mygo.ScriptCommand{Name: "run command", Direct: "echo ran-$((40+2)); pwd", Args: map[string]any{"folder": dir}})

	// then
	// ... the session shown is the result, a second tab is selected, and its shell printed the command's output and stays
	if err != nil || result != (mygo.ScriptObject{Class: scriptSession, ID: a.session}) || len(a.tabs) != 2 || a.active != 1 {
		t.Fatalf("result %v, %v; %d tabs, the %dth selected", result, err, len(a.tabs), a.active+1)
	}
	p := a.tab().Focus
	waitFor(t, tt, "the command's output", func() bool {
		return p.term != nil && strings.Contains(p.term.Text(), "ran-42") && strings.Contains(p.term.Text(), filepath.Base(dir))
	})
}

// TestScriptSessions checks that new session makes a named session that
// the window shows, at its folder, and that show brings back another by
// its name, and fails for a name no session has.
func TestScriptSessions(t *testing.T) {
	// given
	// ... a window on a session
	a, tt := newTestApp(t)
	first := a.session
	waitFor(t, tt, "the session's name", func() bool { ss := a.worldSessions(); return len(ss) == 1 && ss[0].Label != "" })
	firstName := a.worldSessions()[0].Label
	dir, _ := filepath.EvalSymlinks(t.TempDir())

	// when
	// ... a script makes a session named builds at a folder, then shows the first by its name, then a session named nowhere
	made, err := script(a, mygo.ScriptCommand{Name: "new session", Args: map[string]any{"name": "builds", "folder": dir}})
	shownMade := a.session
	madeName, _ := a.sessionOf("builds")
	madeDir := a.tab().Focus.startDir
	_, showErr := script(a, mygo.ScriptCommand{Name: "show", Direct: firstName})
	_, missing := script(a, mygo.ScriptCommand{Name: "show", Direct: "nowhere"})

	// then
	// ... the new session, named builds, was shown at the folder, then the first, and the missing one failed as no such object
	var se scriptError
	if err != nil || made != (mygo.ScriptObject{Class: scriptSession, ID: shownMade}) || madeName != shownMade || shownMade == first || madeDir != dir ||
		a.session != first || !errors.As(missing, &se) || se.code != errAENoSuchObject || showErr != nil {
		t.Errorf("made %v (%v) shown %s at %s; then shows %s, want %s; missing: %v", made, err, shownMade, madeDir, a.session, first, missing)
	}
}

// TestScriptPerform checks that perform runs actions named by title or
// by name, one after another, and fails for an action GoRex lacks.
func TestScriptPerform(t *testing.T) {
	// given
	// ... a window with one pane
	a, _ := newTestApp(t)

	// when
	// ... a script performs Split Pane Right and pane.split.down, then an action named nothing
	_, err := script(a, mygo.ScriptCommand{Name: "perform", Direct: []any{"Split Pane Right", "pane.split.down"}})
	_, missing := script(a, mygo.ScriptCommand{Name: "perform", Direct: "nothing.at.all"})

	// then
	// ... the tab has three panes, and the missing one failed
	if err != nil || len(a.tab().panes()) != 3 || missing == nil {
		t.Errorf("perform: %v; %d panes; missing: %v", err, len(a.tab().panes()), missing)
	}
}

// TestOpenFolders checks that a folder opened with the app, or sent to
// New GoRex Tab at Folder, opens a tab there, and that New GoRex Session
// at Folder opens a session there that the window shows.
func TestOpenFolders(t *testing.T) {
	// given
	// ... a window with one tab, and a folder
	a, tt := newTestApp(t)
	first := a.session
	dir, _ := filepath.EvalSymlinks(t.TempDir())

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
