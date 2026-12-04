package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

// shows reports whether the window draws a text holding s.
func shows(tt *ui.Tester, s string) bool {
	return slices.ContainsFunc(tt.Texts(), func(t string) bool { return strings.Contains(t, s) })
}

// TestSidebar checks that the sidebar lists every session and its tabs,
// that folding a session hides its tabs, and that the tab filter keeps
// only the tabs it matches.
func TestSidebar(t *testing.T) {
	// given
	// ... two sessions, the first with tabs named logs and build, the window showing the second
	a, tt := newTestApp(t)
	first := labels(a)[0]
	a.setTabName(a.tabs[0], "logs")
	a.setTabName(a.newTab(testShell.dir), "build")
	actionNamed("session.new").run(a, nil)
	second := labels(a)[1]

	// when
	// ... the sidebar shows them, then the first session's header is clicked, then it is clicked again and the filter takes "bui"
	waitFor(t, tt, "both sessions' tabs in the sidebar", func() bool { return shows(tt, second) && shows(tt, "logs") && shows(tt, "build") })
	if err := tt.Click(first); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	folded := shows(tt, "logs") || shows(tt, "build")
	if err := tt.Click(first); err != nil {
		t.Fatal(err)
	}
	actionNamed("client.sidebar.filter.focus").run(a, nil)
	tt.Frame()
	tt.Frame()
	tt.Type("bui")
	tt.Frame()

	// then
	// ... folding hid the first session's tabs, and the filter left build alone, under its session
	if folded || !shows(tt, "build") || shows(tt, "logs") || !shows(tt, first) || shows(tt, second) {
		t.Errorf("folded showed tabs: %v; filtered: %q", folded, tt.Texts())
	}
}

// TestActivity checks that Activity lists a program's OSC 7501 report by
// priority, with what a blocked program waits for, and follows the
// report that replaces it, as the pane's header does.
func TestActivity(t *testing.T) {
	// given
	// ... a pane whose program reports that it is blocked on a permission
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	p.stream.Write([]byte(`printf '\033]7501;state=blocked:kind=permission\033\\'` + "\n"))

	// when
	// ... Toggle Activity shows Activity, then the program reports that it is 40% done working
	actionNamed("client.sidebar.activity.toggle").run(a, nil)
	waitFor(t, tt, "the blocked program in Activity", func() bool { return shows(tt, "Blocked") && shows(tt, "Waiting for permission") })
	p.stream.Write([]byte(`printf '\033]7501;state=working:progress=40\033\\'` + "\n"))

	// then
	// ... Activity lists it as working, 40% along, and no longer blocked
	waitFor(t, tt, "the working program in Activity", func() bool {
		return shows(tt, "Working") && shows(tt, "40%") && !shows(tt, "Blocked") && !shows(tt, "Waiting for permission")
	})
}

// TestMuteAndUnread checks that Mark as Unread marks a tab's pane until
// the tab is shown again, and Mute Tab mutes the selected tab and, run
// again, unmutes it.
func TestMuteAndUnread(t *testing.T) {
	// given
	// ... two tabs, the second selected
	a, _ := newTestApp(t)
	first := a.tabs[0]
	a.newTab(testShell.dir)

	// when
	// ... the first tab is marked unread, then Mute Tab runs, then the first tab is shown, then Mute Tab runs twice
	actionNamed("client.tab.unread").run(a, map[string]any{"window_id": first.WID, "unread": true})
	marked := first.unread()
	actionNamed("client.tab.mute").run(a, nil)
	secondMuted := muted(a.tab().WID)
	a.selectTab(0)
	actionNamed("client.tab.mute").run(a, nil)
	firstMuted := muted(first.WID)
	actionNamed("client.tab.mute").run(a, nil)

	// then
	// ... the mark held until the tab showed, and each Mute Tab toggled the selected tab
	if !marked || first.unread() || !secondMuted || !firstMuted || muted(first.WID) {
		t.Errorf("marked %v, after showing %v; muted second %v, first %v then %v", marked, first.unread(), secondMuted, firstMuted, muted(first.WID))
	}
}

// TestNextTabAcrossSessions checks that with the sidebar showing, Show
// Next Tab goes on from a session's last tab to the next session's
// first, in the sidebar's order.
func TestNextTabAcrossSessions(t *testing.T) {
	// given
	// ... two sessions, the window showing the first's only tab, the sidebar showing
	a, tt := newTestApp(t)
	first := a.session
	actionNamed("session.new").run(a, nil)
	second := a.session
	actionNamed("session.select").run(a, map[string]any{"session_id": first})
	waitFor(t, tt, "both sessions in the sidebar", func() bool { return len(a.worldSessions()) == 2 })
	waitFor(t, tt, "the second session's tab", func() bool { tabs, _ := a.sessionTabs(second); return len(tabs) == 1 })

	// when
	// ... Show Next Tab runs
	actionNamed("client.tab.next").run(a, nil)

	// then
	// ... the window shows the second session
	if a.session != second {
		t.Errorf("the window shows %s, want %s", a.session, second)
	}
}

// TestToolbarLayouts checks that a window starts in the sidebar layout,
// its tabs in the sidebar and no tab bar, that Toggle Toolbar Layout puts
// the tabs on top and keeps that in settings.json, and that Toggle
// Sidebar hides the sidebar there too.
func TestToolbarLayouts(t *testing.T) {
	// given
	// ... a new window, with no layout chosen
	a, tt := newTestApp(t)
	t.Cleanup(func() { prefs.TabStyle = "" })
	tt.Frame()
	_, sidebarFirst := tt.Find("Sidebar")
	_, barFirst := tt.Find("Tabs")

	// when
	// ... Toggle Toolbar Layout runs, then Toggle Sidebar
	actionNamed("client.tab_style.toggle").run(a, nil)
	tt.Frame()
	_, sidebarOnTop := tt.Find("Sidebar")
	_, barOnTop := tt.Find("Tabs")
	saved, err := os.ReadFile(settingsPath())
	actionNamed("client.sidebar.toggle").run(a, nil)
	tt.Frame()
	_, sidebarHidden := tt.Find("Sidebar")
	_, barHidden := tt.Find("Tabs")

	// then
	// ... the sidebar showed without a tab bar, then both showed, the layout saved, then the tab bar alone
	if !sidebarFirst || barFirst || !sidebarOnTop || !barOnTop || err != nil || !strings.Contains(string(saved), `"tabStyle": "horizontal"`) || sidebarHidden || !barHidden {
		t.Errorf("first: sidebar %v, bar %v; on top: sidebar %v, bar %v, settings %q %v; hidden: sidebar %v, bar %v",
			sidebarFirst, barFirst, sidebarOnTop, barOnTop, saved, err, sidebarHidden, barHidden)
	}
}
