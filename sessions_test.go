package main

import (
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

// labels are the labels of the server's sessions, in its order.
func labels(a *App) []string {
	var out []string
	for _, s := range a.sessions() {
		out = append(out, s.Label)
	}
	return out
}

// TestNewSession checks that New Session shows a new session in the
// window, after the others, with a tab whose shell runs.
func TestNewSession(t *testing.T) {
	// given
	// ... the app on the server's first session
	a, tt := newTestApp(t)
	first := a.session

	// when
	// ... New Session runs
	actionNamed("session.new").run(a, nil)

	// then
	// ... the window shows a second session, last in the server's list, with one tab running the shell
	list := a.sessions()
	if len(list) != 2 || list[0].ID != first || list[1].ID != a.session || len(a.tabs) != 1 {
		t.Fatalf("sessions %+v, the window's %s, %d tabs", list, a.session, len(a.tabs))
	}
	p := a.tab().Focus
	waitFor(t, tt, "the new session's shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
}

// TestStepSessions checks that Next Session and Previous Session go
// round the server's sessions in order, and Go to Session to the one it
// names.
func TestStepSessions(t *testing.T) {
	// given
	// ... the app with three sessions, showing the third
	a, _ := newTestApp(t)
	first := a.session
	actionNamed("session.new").run(a, nil)
	second := a.session
	actionNamed("session.new").run(a, nil)
	third := a.session

	// when
	// ... Next Session runs, then Previous Session twice, then Go to Session names the third
	var shown []string
	actionNamed("session.next").run(a, nil)
	shown = append(shown, a.session)
	actionNamed("session.previous").run(a, nil)
	shown = append(shown, a.session)
	actionNamed("session.previous").run(a, nil)
	shown = append(shown, a.session)
	actionNamed("session.select").run(a, map[string]any{"session_id": third})
	shown = append(shown, a.session)

	// then
	// ... the window showed the first, the third, the second, then the third
	if want := []string{first, third, second, third}; strings.Join(shown, " ") != strings.Join(want, " ") {
		t.Errorf("shown %v, want %v", shown, want)
	}
}

// TestChangeSession checks that Change Session… lists the sessions and
// shows the one chosen, and Rename Session names the window's.
func TestChangeSession(t *testing.T) {
	// given
	// ... the app with two sessions, showing the second
	a, tt := newTestApp(t)
	first := a.session
	firstLabel := labels(a)[0]
	actionNamed("session.new").run(a, nil)

	// when
	// ... Change Session… opens and takes the first session's label, then Rename Session takes a name
	actionNamed("session.switch").run(a, nil)
	tt.Frame()
	listed := tt.Texts()
	tt.Type(firstLabel)
	tt.Key(0, ui.KeyEnter)
	tt.Frame()
	actionNamed("session.rename").run(a, nil)
	tt.Frame()
	tt.Type("work")
	tt.Key(0, ui.KeyEnter)
	tt.Frame()

	// then
	// ... the palette listed both sessions, the window shows the first, which is now named work
	if l := labels(a); !strings.Contains(strings.Join(listed, "\n"), l[1]) || a.session != first || l[0] != "work" {
		t.Errorf("palette %q, sessions %q, the window's %s, want %s", listed, l, a.session, first)
	}
}

// TestUndoClose checks that Undo Close reopens, newest first, what the
// app closed: a pane where it was, a tab, and a session, which the window
// shows again.
func TestUndoClose(t *testing.T) {
	// given
	// ... the app with two tabs, the second split, and a second session it shows
	a, _ := newTestApp(t)
	first := a.session
	a.newTab(testShell.dir)
	a.split(false)
	closedPane := a.tab().Focus.Block
	firstTab := a.tabs[0].WID
	actionNamed("session.new").run(a, nil)
	actionNamed("session.select").run(a, map[string]any{"session_id": first})

	// when
	// ... Close closes the focused pane, Close Tab the first tab, Close Session the session, and Undo Close runs after each
	actionNamed("client.close").run(a, nil)
	panesClosed := len(a.tab().panes())
	actionNamed("session.undo_close").run(a, nil)
	paneBack := a.tab().Focus.Block
	a.selectTab(0)
	actionNamed("client.tab.close").run(a, nil)
	tabsClosed := len(a.tabs)
	actionNamed("session.undo_close").run(a, nil)
	tabBack := a.tab().WID
	actionNamed("session.close").run(a, nil)
	shownAfterClose := a.session
	actionNamed("session.undo_close").run(a, nil)

	// then
	// ... each came back: the pane, focused; the tab, shown; the session, shown in the window with its two tabs
	if panesClosed != 1 || paneBack != closedPane || tabsClosed != 1 || tabBack != firstTab || shownAfterClose == first || a.session != first || len(a.tabs) != 2 {
		t.Errorf("%d panes after Close, pane %s back (want %s), %d tabs after Close Tab, tab %s back (want %s), %s shown after Close Session, %s and %d tabs after its undo",
			panesClosed, paneBack, closedPane, tabsClosed, tabBack, firstTab, shownAfterClose, a.session, len(a.tabs))
	}
}

// TestNewWindow checks that New Window opens another window on the
// window's session, and that a window whose session another closes shows
// another session.
func TestNewWindow(t *testing.T) {
	// given
	// ... the app with two sessions, showing the first
	a, _ := newTestApp(t)
	first := a.session
	actionNamed("session.new").run(a, nil)
	second := a.session
	actionNamed("session.select").run(a, map[string]any{"session_id": first})

	// when
	// ... New Window opens a window, which then closes the first session
	actionNamed("client.window.new").run(a, nil)
	b := a.windows[len(a.windows)-1]
	bt := ui.NewTester(b.view, 1000, 620)
	opened := b.session
	actionNamed("session.close").run(b, nil)

	// then
	// ... the new window showed the first session; both show the second once it closed
	tt := ui.NewTester(a.view, 1000, 620)
	waitFor(t, tt, "the first window to leave the closed session", func() bool { return a.session == second })
	bt.Frame()
	if len(a.windows) != 2 || opened != first || b.session != second {
		t.Errorf("%d windows, the new one opened on %s (want %s), shows %s (want %s)", len(a.windows), opened, first, b.session, second)
	}
}
