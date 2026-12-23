package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

// TestCloseConfirmation checks that closing a pane whose program reports
// that it works asks first, in Rex's words, that Close and Close Window run
// without a key while it asks close nothing, and that Close then closes the
// pane.
func TestCloseConfirmation(t *testing.T) {
	// given
	// ... a tab of two panes, the focused one's program working
	a, tt := newTestApp(t)
	closed := false
	a.closeWindow = func() { closed = true }
	a.split(false)
	tab := a.tab()
	p := tab.Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	report(p, "state=working")
	waitFor(t, tt, "the working record", func() bool { r, _ := a.world.blockStatus(p.Block); return r.State == "working" })

	// when
	// ... Close is chosen, then Close and Close Window again while it asks
	actionNamed("client.close").run(a, nil)
	tt.Frame()
	actionNamed("client.close").run(a, nil)
	actionNamed("client.window.close").run(a, nil)
	tt.Frame()
	asked := tt.HasText("Did you mean to close this pane?") && tt.HasText("is still working")
	panesWhileAsked := len(tab.panes())
	readQuestion(t, a, tt)
	if err := tt.Click("Close"); err != nil {
		t.Fatalf("%v; texts %q", err, tt.Texts())
	}
	waitFor(t, tt, "the pane to close", func() bool { return len(a.tab().panes()) == 1 })

	// then
	// ... it asked, kept both panes and the window meanwhile, and Close closed the working pane alone
	if !asked || panesWhileAsked != 2 || closed || a.tab().panes()[0] == p {
		t.Errorf("asked %v, %d panes while asked, window closed %v", asked, panesWhileAsked, closed)
	}
}

// closeKey is the close shortcut on this system.
func closeKey(t *testing.T, a *App) (ui.Modifiers, ui.Key) {
	t.Helper()
	keys := a.keysOf("client.close", nil)
	mods, key, ok := uiKeyOf(keys[0])
	if !ok {
		t.Fatalf("no key for Close: %q", keys)
	}
	return mods, key
}

// readQuestion waits until the question has been on screen long enough to
// be answered.
func readQuestion(t *testing.T, a *App, tt *ui.Tester) {
	t.Helper()
	waitFor(t, tt, "the question to be read", func() bool { return a.asking != nil && a.asking.read() })
}

// TestCloseQuestionElsewhere asks to close a session, then shows another in
// the window, as Next Session's key or a script may meanwhile, and checks
// that the close shortcut's answer ends neither.
func TestCloseQuestionElsewhere(t *testing.T) {
	// given
	// ... a second session, and the window asking about the first
	keepPrefs(t)
	prefs.CloseConfirm = "always"
	a, tt := newTestApp(t)
	other := a.createSession()
	run(a, "session.close", nil)
	readQuestion(t, a, tt)

	// when
	// ... the window goes to the second as the question is confirmed
	a.goToSession(other)
	a.closeAgain(false)
	tt.Frame()
	tt.Frame()

	// then
	// ... the question is gone, and both sessions are there
	if a.asking != nil || a.session != other || len(a.sessions()) != 2 {
		t.Errorf("still asking %v, in the other session %v, %d sessions", a.asking != nil, a.session == other, len(a.sessions()))
	}
}

// TestCloseShortcutConfirms holds the close shortcut on a pane that works,
// then presses it again, and checks that only the press confirms the
// question.
func TestCloseShortcutConfirms(t *testing.T) {
	// given
	// ... a tab of two panes, the focused one's program working
	keepPrefs(t)
	a, tt := newTestApp(t)
	a.split(false)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	report(p, "state=working")
	waitFor(t, tt, "the working record", func() bool { r, _ := a.world.blockStatus(p.Block); return r.State == "working" })
	mods, key := closeKey(t, a)

	// when
	// ... Close asks, the shortcut comes again before a frame shows the
	// question, comes again with Space as soon as one does, then is held for
	// a while, let go and pressed again
	run(a, "client.close", nil)
	a.closeAgain(false)
	tt.Frame()
	tt.Key(mods, key)
	tt.Key(0, ui.KeySpace)
	tt.Frame()
	unseen := a.asking != nil && !a.asking.again
	readQuestion(t, a, tt)
	for range 20 {
		tt.HoldKey(mods, key)
		tt.Frame()
	}
	a.closeAgain(true)
	tt.Frame()
	held := a.asking != nil && len(a.tab().panes()) == 2
	tt.Key(mods, key)
	waitFor(t, tt, "the pane to close", func() bool { return len(a.tab().panes()) == 1 })

	// then
	// ... neither the presses before the question was read nor the held key
	// confirmed it, and the press after closed the working pane alone
	if !unseen || !held || a.asking != nil || a.tab().panes()[0] == p {
		t.Errorf("kept before the question showed %v, kept while held %v, still asking %v", unseen, held, a.asking != nil)
	}
}

// TestCloseShortcutLink checks that the close shortcut answers no question
// but that of a close.
func TestCloseShortcutLink(t *testing.T) {
	// given
	// ... a window that asks before it opens a link
	a, tt := newTestApp(t)
	answered := false
	a.ask("Open?", "", []string{"Cancel", "Open"}, func(int) { answered = true })
	tt.Frame()
	tt.Frame()

	// when
	// ... the close shortcut is pressed
	mods, key := closeKey(t, a)
	tt.Key(mods, key)
	a.closeAgain(false)
	tt.Frame()
	tt.Frame()

	// then
	// ... the question stays, and the pane too
	if answered || a.asking == nil || len(a.tab().panes()) != 1 {
		t.Errorf("answered %v, still asking %v", answered, a.asking != nil)
	}
}

// TestCloseConfirmationSetting goes through Confirm before closing's
// choices: Automatic lets an idle pane close at once, Always asks for it
// and for tabs and sessions, naming nothing, and Never closes a pane whose
// program works.
func TestCloseConfirmationSetting(t *testing.T) {
	// given
	// ... two tabs, the second of two idle panes
	keepPrefs(t)
	a, tt := newTestApp(t)
	a.newTab("")
	a.split(false)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	choose := func(v string) { run(a, "client.setting.interface.undo_close.confirm", map[string]any{"value": v}) }
	asked := func(act string) string {
		run(a, act, nil)
		tt.Frame()
		if a.asking == nil {
			return ""
		}
		got := a.asking.title + a.asking.message
		if err := tt.Click("Cancel"); err != nil {
			t.Fatal(err)
		}
		waitFor(t, tt, "the question to go", func() bool { return a.asking == nil })
		return got
	}

	// when
	// ... each close is asked for with Always, others there are none of
	// too, an idle pane closes with Automatic and a working one with Never
	choose("always")
	var always []string
	for _, act := range []string{"client.close", "client.tab.close", "session.close", "pane.close_others", "client.tab.close_others"} {
		always = append(always, asked(act))
	}
	choose("automatic")
	automatic := asked("client.close")
	left := len(a.tab().panes())
	choose("always")
	alone := asked("pane.close_others")
	p = a.tab().Focus
	waitFor(t, tt, "the first shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	report(p, "state=working")
	waitFor(t, tt, "the working record", func() bool { r, _ := a.world.blockStatus(p.Block); return r.State == "working" })
	choose("never")
	never := asked("client.close")
	var closing []string
	for _, s := range settingsList {
		if s.page == "interface" && s.section == "Closing" {
			closing = append(closing, s.title)
		}
	}

	// then
	// ... Always alone asked, with Rex's titles and nothing else, each other
	// close was done, and the setting stands before Time limit
	if fmt.Sprint(closing) != "[Confirm before closing Time limit]" {
		t.Errorf("Closing holds %q", closing)
	}
	want := []string{"Did you mean to close this pane?", "Did you mean to close this tab?", "Did you mean to close this session?",
		"Did you mean to close the other panes?", "Did you mean to close the other tabs?"}
	if fmt.Sprint(always) != fmt.Sprint(want) || automatic != "" || left != 1 || alone != "" || never != "" || len(a.tabs) != 1 {
		t.Errorf("Always asked %q, then with no other panes %q; Automatic %q, %d panes left; Never %q, %d tabs left", always, alone, automatic, left, never, len(a.tabs))
	}
}
