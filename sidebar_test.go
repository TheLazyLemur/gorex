package main

import (
	"fmt"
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

// TestSidebarRows checks the sidebar's rows against Rex's (ui-audit.md
// 1.1-1.6, measured in the user's Rex): the host a heading at the top, a
// session a small label on the tabs' edge, tabs 32 apart in a capsule
// when selected, a gap above the next host, the sidebar flat on the
// window, and a working program's tab with Rex's three dots at its end.
// TestSidebarTabIcon checks that a tab's icon in the sidebar is one tile
// of 20 by 20, as Rex's, however many panes the tab has.
func TestSidebarTabIcon(t *testing.T) {
	// given
	// ... tabs one and two, two of three panes, one selected
	a, tt := newTestApp(t)
	namedTabs(t, a, tt, "one", "two")
	a.selectTab(1)
	a.split(false)
	a.split(true)
	a.selectTab(0)
	tt.Frame()
	tt.Frame()

	// when
	// ... the sidebar is drawn
	row, ok := tt.Find("two ")
	if !ok {
		t.Fatalf("no tab two in %q", tt.Texts())
	}
	img := tt.Image()
	bg := img.RGBAAt(int(row.X+3), int(row.Y+row.H/2))
	far := func(x, y int) bool {
		c := img.RGBAAt(x, y)
		d := func(a, b uint8) int { return max(int(a)-int(b), int(b)-int(a)) }
		return max(d(c.R, bg.R), d(c.G, bg.G), d(c.B, bg.B)) > 24
	}
	x0, y0, x1, y1 := 1<<30, 1<<30, -1, -1
	for y := int(row.Y) - 6; y < int(row.Y+row.H)+6; y++ {
		for x := int(row.X) + 4; x < int(row.X)+36; x++ {
			if far(x, y) {
				x0, y0, x1, y1 = min(x0, x), min(y0, y), max(x1, x), max(y1, y)
			}
		}
	}

	// then
	// ... the icon's drawn pixels fit a 20 by 20 square
	if w, h := x1-x0+1, y1-y0+1; w > 20 || h > 20 {
		t.Errorf("icon drawn %dx%d at (%d,%d), want at most 20x20", w, h, x0, y0)
	}
}

func TestSidebarRows(t *testing.T) {
	// given
	// ... the app also connected to devbox, this machine's session with tabs one and two, two's program working, one selected
	a, tt := newTestApp(t)
	putHost(t, "devbox", remoteServer(t))
	a.connectSaved()
	namedTabs(t, a, tt, "one", "two")
	session := labels(a)[0]
	p := a.tabs[1].Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	report(p, "state=working")
	a.selectTab(0)
	waitFor(t, tt, "devbox and the working tab", func() bool {
		_, d := tt.Find("devbox")
		_, w := tt.Find("Working")
		return d && w
	})

	// when
	// ... the sidebar is drawn
	tt.Frame()
	find := func(s string) ui.Rect {
		r, ok := tt.Find(s)
		if !ok {
			t.Fatalf("no %q in %q", s, tt.Texts())
		}
		return r
	}
	sidebar, host, label, devbox := find("Sidebar"), find(thisMachine()), find(session), find("devbox")
	one, two, dots := find("one "), find("two "), find("Working")
	img := tt.Image()
	at := func(x, y float32) [4]uint8 { c := img.RGBAAt(int(x), int(y)); return [4]uint8{c.R, c.G, c.B, c.A} }
	cy := func(r ui.Rect) float32 { return r.Y + r.H/2 }
	near := func(what string, got, want, tol float32) {
		if got < want-tol || got > want+tol {
			t.Errorf("%s %.1f, want %.1f±%.1f", what, got, want, tol)
		}
	}

	// then
	// ... no host chip nor Sessions heading above the host, which is a heading of a name beside its symbol
	if slices.Contains(tt.Texts(), "Sessions") {
		t.Errorf("a Sessions heading in %q", tt.Texts())
	}
	near("host's centre", cy(host), titleH+12, 2)
	near("host's name from the tab's edge", host.X-one.X, 38, 1.5)
	// ... the session a smaller label on the tabs' icons' edge, the rows spaced as Rex's
	near("label from the tab's edge", label.X-one.X, 10, 1)
	if label.H >= host.H {
		t.Errorf("label %.1f tall, host %.1f: want the label's type smaller", label.H, host.H)
	}
	near("host to label", cy(label)-cy(host), 27.5, 2)
	near("label to tab", cy(one)-cy(label), 30.5, 1.5)
	near("tab to tab", cy(two)-cy(one), 32, 0.5)
	near("tab to next host", cy(devbox)-cy(two), 47.5, 1.5)
	// ... the tab 30 tall, 6 in from the sidebar's edge, its selection a capsule whose corner is the sidebar's
	near("tab's height", one.H, 30, 0.5)
	near("tab's inset", one.X-sidebar.X, 6, 0.5)
	if at(one.X+2, one.Y+2) != at(sidebar.X+2, one.Y+2) || at(one.X+4, cy(one)) == at(sidebar.X+2, cy(one)) {
		t.Errorf("selected tab's corner %v, inside %v, sidebar %v: want a capsule", at(one.X+2, one.Y+2), at(one.X+4, cy(one)), at(sidebar.X+2, one.Y+2))
	}
	// ... the sidebar paints nothing over the window: its top is the window's just above it, but for the window's gradient
	in, out := at(sidebar.X+2, sidebar.Y+2), at(sidebar.X+2, sidebar.Y-2)
	for i := range 3 {
		near(fmt.Sprintf("sidebar's top, channel %d, against the window's", i), float32(in[i]), float32(out[i]), 2)
	}
	// ... the working tab's three dots end 8 short of its end
	near("dots' width", dots.W, 15, 2)
	near("dots' end", two.X+two.W-dots.X-dots.W, 8, 1)
}

// TestTitleRowActivity checks Rex's Activity button: an eye in the title
// row before the command palette's, its badge a dot at its top right
// while a program wants the user, and no Activity button in the footer.
func TestTitleRowActivity(t *testing.T) {
	// given
	// ... two tabs, the first selected, no program reporting
	a, tt := newTestApp(t)
	namedTabs(t, a, tt, "one", "two")
	p := a.tabs[1].Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	a.selectTab(0)
	k := colorsFor(a.dark)
	find := func(s string) ui.Rect {
		r, ok := tt.Find(s)
		if !ok {
			t.Fatalf("no %q in %q", s, tt.Texts())
		}
		return r
	}
	badge := func() [3]uint8 {
		r := find("Show Activity")
		c := tt.Image().RGBAAt(int(r.X+r.W/2+7), int(r.Y+r.H/2-5))
		return [3]uint8{c.R, c.G, c.B}
	}

	// when
	// ... the window is drawn quiet, then the second tab's program blocks, then the eye is clicked
	tt.Frame()
	quiet := badge()
	report(p, "state=blocked")
	waitFor(t, tt, "the blocked program", func() bool { tt.Frame(); return a.wantsAttention() })
	tt.Frame()
	eye, palette, toggle := find("Show Activity"), find("Command Palette"), find("Hide Sidebar")
	blocked := badge()
	buttons := 0
	for _, s := range tt.Texts() {
		if s == "Show Activity" {
			buttons++
		}
	}
	tt.Click("Show Activity")
	tt.Frame()
	_, hide := tt.Find("Hide Activity")

	// then
	// ... one Activity button, in the title row after the sidebar's and 30 before the command palette's
	if buttons != 1 || eye.Y+eye.H > titleH || eye.X < toggle.X+toggle.W || eye.Y+eye.H/2 != palette.Y+palette.H/2 {
		t.Errorf("%d Activity buttons, the eye at %v, sidebar toggle %v, palette %v", buttons, eye, toggle, palette)
	}
	if d := palette.X - eye.X; d < 28 || d > 32 {
		t.Errorf("eye to palette %.1f, want 30±2", d)
	}
	// ... no badge while quiet, the badge in the working colour while a program blocks
	want := [3]uint8{k.working.R, k.working.G, k.working.B}
	if quiet == want || blocked != want {
		t.Errorf("badge quiet %v, blocked %v, want none then %v", quiet, blocked, want)
	}
	// ... the eye shows Activity
	if !a.activity || !hide {
		t.Errorf("after the click Activity shows %v, Hide Activity %v", a.activity, hide)
	}
}

// TestSidebarFooter checks Rex's footer: the filter button at the left,
// New Session and Add Remote Host at the right, no field until the space
// beside the filter button is clicked, Add Remote Host giving way to a
// query, and the field gone again once empty and left.
func TestSidebarFooter(t *testing.T) {
	// given
	// ... a window
	a, tt := newTestApp(t)
	tt.Frame()
	find := func(s string) ui.Rect {
		r, ok := tt.Find(s)
		if !ok {
			t.Fatalf("no %q in %q", s, tt.Texts())
		}
		return r
	}
	sidebar, filter, newSession, addHost := find("Sidebar"), find("Filter Hosts"), find("New Session"), find("Add Remote Host")
	idle := a.filterOpen

	// when
	// ... the space between the buttons is clicked and "zz" typed, then Escape pressed
	tt.ClickAt(filter.X+filter.W+20, filter.Y+filter.H/2)
	tt.Frame()
	tt.Frame()
	tt.Type("zz")
	tt.Frame()
	_, hostWithQuery := tt.Find("Add Remote Host")
	typed := a.filter
	tt.Key(0, ui.KeyEscape)
	tt.Frame()
	tt.Frame()

	// then
	// ... the filter button 15 in from the sidebar's edge and its centre 24.5 above its bottom, the right two 30 apart on its line
	near := func(what string, got, want, tol float32) {
		if got < want-tol || got > want+tol {
			t.Errorf("%s %.1f, want %.1f±%.1f", what, got, want, tol)
		}
	}
	near("filter's centre from the edge", filter.X+filter.W/2-sidebar.X, 15, 1)
	near("filter's centre from the bottom", sidebar.Y+sidebar.H-(filter.Y+filter.H/2), 24.5, 1.5)
	near("New Session to Add Remote Host", addHost.X-newSession.X, 30, 0.5)
	near("New Session's line", newSession.Y, filter.Y, 0.5)
	// ... no field until clicked, the query typed in it, Add Remote Host hidden for it, and the field gone after Escape
	if idle || typed != "zz" || hostWithQuery || a.filterOpen || a.filter != "" {
		t.Errorf("open idle %v, typed %q, Add Remote Host with a query %v, open after Escape %v with %q", idle, typed, hostWithQuery, a.filterOpen, a.filter)
	}
}

// TestHostFilter checks the filter button's popover: a host unticked
// leaves the sidebar and is remembered, no host ticked says so, and All
// Hosts brings them back.
func TestHostFilter(t *testing.T) {
	// given
	// ... the app connected to devbox too, showing its heading
	a, tt := newTestApp(t)
	t.Cleanup(func() { prefs.ShownHosts, prefs.OnlineHosts = nil, false })
	putHost(t, "devbox", remoteServer(t))
	a.connectSaved()
	waitFor(t, tt, "devbox", func() bool { return shows(tt, "devbox") })

	// when
	// ... the filter button is clicked and devbox unticked, then This Mac, then All Hosts chosen
	tt.Click("Filter Hosts")
	tt.Frame()
	popover := shows(tt, "All Hosts") && shows(tt, "Online Hosts")
	tt.Click("Show devbox")
	tt.Frame()
	_, devboxShown := tt.Find("Host devbox")
	_, macShown := tt.Find("Host " + thisMachine())
	saved, err := os.ReadFile(settingsPath())
	tt.Click("Show " + thisMachine())
	tt.Frame()
	none := shows(tt, "No hosts are selected")
	tt.Click("All Hosts")
	tt.Frame()
	_, devboxBack := tt.Find("Host devbox")

	// then
	// ... the popover offered the hosts, devbox left while This Mac stayed, remembered by ID, none ticked said so, and All Hosts brought devbox back
	if !popover || devboxShown || !macShown || err != nil || !strings.Contains(string(saved), `"sidebarShownHostIDs": [`) || !none || !devboxBack {
		t.Errorf("popover %v; devbox unticked: devbox %v, This Mac %v, settings %v %q; none ticked says so %v; All Hosts: devbox %v",
			popover, devboxShown, macShown, err, saved, none, devboxBack)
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
	report(p, "state=blocked:kind=permission")

	// when
	// ... Toggle Activity shows Activity, then the program reports that it is 40% done working
	actionNamed("client.sidebar.activity.toggle").run(a, nil)
	waitFor(t, tt, "the blocked program in Activity", func() bool { return shows(tt, "Blocked") && shows(tt, "Waiting for permission") })
	report(p, "state=working:progress=40")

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

// TestTabIndicatorsBuildNoFrames checks that the dots of a working tab and
// the pulse of a blocked one move without the view being built again at
// once: built anew on every refresh of the display, such a tab kept the
// window drawing some 120 frames a second.
func TestTabIndicatorsBuildNoFrames(t *testing.T) {
	for name, indicator := range map[string]func(c *ui.Context){
		"working": func(c *ui.Context) { workingDots(c, colorsOf(c)) },
		"blocked": func(c *ui.Context) { ui.Box(c).Size(13, 13).Opacity(blockedPulse(c)) },
	} {
		t.Run(name, func(t *testing.T) {
			// given
			// ... a view showing the indicator, counting how often it is built
			builds := 0
			tt := ui.NewTester(func(c *ui.Context) {
				builds++
				indicator(c)
			}, 100, 40)
			builds = 0

			// when
			// ... a frame is asked for
			tt.Frame()

			// then
			// ... the view is built once, the indicator asking for no frame at once
			if builds != 1 {
				t.Errorf("the view was built %d times for one frame, want once", builds)
			}
		})
	}
}
