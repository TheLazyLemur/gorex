package main

import (
	"fmt"
	"log"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

// menu builds the menu bar, noting in a.menuKeys the keys it takes.
func (a *App) menu() *mygo.Menu {
	a.menuKeys = map[string]bool{}
	item := func(name, label string, b *binding) *mygo.MenuItem {
		act := actionNamed(name)
		var args map[string]any
		if b != nil {
			args = b.args
		}
		key := ""
		for _, k := range a.keysOf(name, args) {
			// macOS's menus take Command's keys alone.
			if runtime.GOOS != "darwin" || strings.Contains(k, "cmd") {
				key = k
				break
			}
		}
		// Windows's menus take no keys: the shortcut handler has them all.
		if key != "" && runtime.GOOS != "windows" {
			a.menuKeys[key] = true
		}
		return &mygo.MenuItem{Label: cmpOr(label, act.title), Accelerator: accelerator(key), Click: func(*mygo.MenuItem, *mygo.Window) {
			w, repeats := a.front(), mygo.MenuKeyRepeats()
			switch {
			case w == nil:
				if name == "client.tab.new" || name == "client.window.new" || name == "session.new" {
					mygo.RunOnMain(a.shared.open)
				}
			case w.recording != nil && key != "":
				// Change Shortcut… records the key the menu took.
				w.do(func() { w.takeMenuKey(key) })
			case name == "client.close":
				w.do(func() {
					if w.asking != nil {
						w.closeAgain(repeats)
					} else if w.win != nil {
						act.run(w, args)
					}
				})
			default:
				w.run(act, args)
			}
		}}
	}
	// items are action items, "-" a separator.
	items := func(names ...string) []*mygo.MenuItem {
		var out []*mygo.MenuItem
		for _, n := range names {
			if n == "-" {
				out = append(out, mygo.Separator())
			} else {
				out = append(out, item(n, "", nil))
			}
		}
		return out
	}
	role := func(r mygo.MenuRole) *mygo.MenuItem { return &mygo.MenuItem{Role: r} }
	sub := func(label string, list []*mygo.MenuItem) *mygo.MenuItem {
		return &mygo.MenuItem{Label: label, Submenu: list}
	}

	appMenu := []*mygo.MenuItem{role(mygo.RoleAbout), mygo.Separator(), item("client.settings", "", nil), mygo.Separator(),
		role(mygo.RoleServices), mygo.Separator(), role(mygo.RoleHide), role(mygo.RoleHideOthers), role(mygo.RoleUnhide),
		mygo.Separator(), role(mygo.RoleQuit)}

	edit := []*mygo.MenuItem{role(mygo.RoleUndo), role(mygo.RoleRedo), mygo.Separator(), role(mygo.RoleCut), role(mygo.RoleCopy),
		role(mygo.RolePaste), role(mygo.RoleSelectAll), mygo.Separator(),
		sub("Find", items("client.find.open", "client.find.next", "client.find.previous")), item("pane.copy_mode.enter", "", nil)}

	var appearance []*mygo.MenuItem
	for _, m := range []struct{ label, value string }{{"System", ""}, {"Light", "light"}, {"Dark", "dark"}} {
		appearance = append(appearance, &mygo.MenuItem{Label: m.label, Type: mygo.MenuItemRadio, Checked: prefs.Appearance == m.value,
			Click: func(*mygo.MenuItem, *mygo.Window) { a.setAppearance(m.value) }})
	}
	appearance = append(appearance, mygo.Separator(),
		item("client.appearance.switch_mode", "", &binding{args: map[string]any{"mode": "toggle"}}),
		item("client.theme.change", "", nil), item("client.theme.import", "Import Theme File…", nil))

	view := items("client.palette.toggle", "pane.go_to", "pane.go_to_directory", "pane.insert_path", "pane.insert_file",
		"pane.view_activity", "client.quick_look", "-", "pane.zoom", "pane.balance", "-")
	view = append(view,
		sub("Focus", items("pane.focus.left", "pane.focus.right", "pane.focus.up", "pane.focus.down", "pane.focus_next", "pane.focus_previous")),
		sub("Move", items("pane.move.left", "pane.move.right", "pane.move.up", "pane.move.down", "-", "pane.move_to_new_tab", "pane.move_to_tab")))
	view = append(view, items("-", "client.sidebar.toggle", "client.tab_style.toggle", "client.sidebar.activity.toggle",
		"client.sidebar.activity.by_session", "client.sidebar.activity.by_priority", "client.sidebar.filter.focus",
		"client.notice.dismiss", "-", "client.font.increase", "client.font.decrease", "client.font.reset")...)
	view = append(view, sub("Appearance", appearance))
	view = append(view, items("-", "client.window.fullscreen.toggle", "client.visibility.toggle", "client.quick_terminal.toggle")...)
	view = append(view, &mygo.MenuItem{Role: mygo.RoleToggleDevTools, Label: "Inspector", Hidden: !mygo.IsDev()})

	tabs := items("client.tab.next", "client.tab.previous", "-")
	for _, b := range keysOf("client.tab.goto") {
		tabs = append(tabs, item("client.tab.goto", fmt.Sprintf("Show Tab %v", b.args["index"]), &b))
	}
	tabs = append(tabs, items("-", "client.tab.rename", "client.tab.move.backward", "client.tab.move.forward",
		"client.tab.move_to_new_window", "client.tab.move_to_previous_session", "client.tab.move_to_next_session", "-",
		"client.tab.mute", "client.tab.unread", "-", "client.tab.close_others")...)

	return mygo.NewMenu([]*mygo.MenuItem{
		{Role: mygo.RoleAppMenu, Submenu: appMenu},
		sub("Shell", items("client.window.new", "client.tab.new", "-", "pane.split.left", "pane.split.right", "pane.split.up",
			"pane.split.down", "pane.split.auto", "-", "client.close", "client.tab.close", "client.window.close", "-",
			"client.onboarding", "client.agents.setup", "-", "client.diagnostics", "client.version.copy", "client.debug.copy",
			"client.server.restart")),
		sub("Session", items("session.new", "session.switch", "session.next", "session.previous", "-", "session.rename",
			"session.close", "session.undo_close")),
		sub("Edit", edit),
		sub("View", view),
		sub("Tabs", tabs),
		role(mygo.RoleWindowMenu),
	})
}

// do runs fn on the window's thread, as a change that redraws it.
func (a *App) do(fn func()) {
	if win := a.window(); win != nil {
		win.Update(fn)
	}
}

// run runs an action in the window, unless the window closed first.
func (a *App) run(act *action, args map[string]any) {
	a.do(func() {
		if a.win != nil {
			act.run(a, args)
		}
	})
}

// closeAny closes the focused pane, or else the tab, or else the window.
func (a *App) closeAny() {
	t := a.tab()
	switch {
	case t != nil && t.Focus != nil:
		a.closePane(t.Focus)
	case t != nil:
		a.closeTab(t)
	default:
		a.closeWindowNow()
	}
}

// closeWindowNow closes the window, but not while it asks before closing
// work (confirmClose).
func (a *App) closeWindowNow() {
	if a.closeWindow != nil && a.asking == nil {
		a.closeWindow()
	}
}

func (a *App) toggleFullScreen() {
	if a.win != nil {
		a.win.ToggleFullScreen()
	}
}

// gotoTab shows the tab at index, counted from one, -1 the last, as Rex's
// app counts them, or the last when there are fewer.
func (a *App) gotoTab(args map[string]any) {
	n, err := strconv.Atoi(fmt.Sprint(args["index"]))
	if a.paletteOpen && err == nil {
		a.chooseRow(n)
		return
	}
	if n == -1 {
		n = len(a.tabs)
	}
	if err == nil && n >= 1 && len(a.tabs) > 0 {
		a.selectTab(min(n, len(a.tabs)) - 1)
	}
}

// chooseRow chooses the palette's row numbered n, from one, -1 the last,
// as Rex's lists' ListMotion.choose(ordinal) and chooseLast: Go to Tab's
// keys reach the open palette, Rex's palette panel claiming list keys
// (its onClaimsListKeyPress). Which keys choose is inferred.
func (a *App) chooseRow(n int) {
	items := a.paletteItems()
	if n == -1 {
		n = len(items)
	}
	if n >= 1 && n <= len(items) {
		a.paletteOpen = false
		items[n-1].run()
	}
}

// focusNext has the server move the focus, by method, and gives the pane
// it moved to the keyboard.
func (a *App) focusNext(method string, params map[string]any) {
	if a.call(method, params, nil) != nil {
		return // call reported it
	}
	a.sync()
	if t := a.tab(); t != nil {
		a.focusReq = t.Focus
	}
}

// reloadConfig has the server load its configuration file again.
//
// shortcut: what the load finds wrong goes to the log alone, as how Rex's
// app shows it is unchecked; show it once phase 4 brings the app's notices.
func (a *App) reloadConfig() {
	var out struct {
		Diagnostics []struct{ Severity, Source, Message string } `json:"diagnostics"`
	}
	if err := a.local().client.Call("server.config_reload", map[string]any{}, &out); err != nil {
		log.Printf("server.config_reload: %v", err)
		a.err = err.Error()
		return
	}
	for _, d := range out.Diagnostics {
		log.Printf("configuration: %s %s: %s", d.Severity, d.Source, d.Message)
	}
}

// resizePane moves the divider nearest the focused pane toward direction
// by amount, a percentage of the split it divides, 5 when left out, as
// Rex's app does.
func (a *App) resizePane(args map[string]any) {
	amount, ok := args["amount"].(float64)
	if !ok {
		amount = 5
	}
	if d, ok := steps[fmt.Sprint(args["direction"])]; ok {
		a.resizeFocused(d[0], d[1], float32(amount/100))
	}
}

// closeFocused closes the shown tab's focused pane, as Close Pane does.
func (a *App) closeFocused() {
	if t := a.tab(); t != nil && t.Focus != nil {
		a.closePane(t.Focus)
	}
}

// closeActiveTab closes the shown tab, as Close Tab does.
func (a *App) closeActiveTab() {
	if t := a.tab(); t != nil {
		a.closeTab(t)
	}
}

func (a *App) cycleTab(d int) {
	// With the sidebar showing, the tabs go on into the next session's,
	// in the sidebar's order, as in Rex.
	if to := a.active + d; !a.noSidebar && (to < 0 || to >= len(a.tabs)) && a.stepSessionTab(d) {
		return
	}
	if n := len(a.tabs); n > 1 {
		a.selectTab(((a.active+d)%n + n) % n)
	}
}

// stepSessionTab shows the first tab of the session after the window's,
// or the last of the one before, reporting whether there was one.
func (a *App) stepSessionTab(d int) bool {
	list := a.worldSessions()
	i := slices.IndexFunc(list, func(s sessionInfo) bool { return s.ID == a.session })
	n := len(list)
	if n < 2 || i < 0 {
		return false
	}
	next := list[((i+d)%n+n)%n].ID
	tabs, _ := a.sessionTabs(next)
	if len(tabs) == 0 {
		return false
	}
	t := tabs[0]
	if d < 0 {
		t = tabs[len(tabs)-1]
	}
	a.selectSession(map[string]any{"session_id": next, "window_id": t.WID})
	return true
}

// startRename opens the shown tab's name for editing, where the tabs are
// drawn: the tab bar, or the sidebar, which it shows.
func (a *App) startRename() {
	t := a.tab()
	if t == nil {
		return
	}
	a.renaming, a.renameText, a.renameFocus = t, t.Name, false
	// The rename field takes the keyboard; a pending focus request would
	// hand it back to a terminal.
	a.focusReq = nil
	if !tabsOnTop() {
		a.noSidebar = false
	}
}

// keysChanged shows the keymap's keys on the menus.
func (a *App) keysChanged() {
	if a.win != nil {
		mygo.App.SetMenu(a.menu())
	}
}

// paletteKind is what the palette lists, and what choosing does.
type paletteKind int

const (
	// paletteActions runs an action; paletteShortcut, Change Shortcut…'s,
	// records a key for one.
	paletteActions paletteKind = iota
	paletteShortcut
	// paletteGoTo is Go to Anything's, of sessions, tabs and panes, and
	// paletteActivity View Activity…'s, of the panes reporting their
	// status.
	paletteGoTo
	paletteActivity
	// paletteSessions is Change Session…'s, of the server's sessions.
	paletteSessions
	// paletteRename takes Rename Session's new name, and paletteRenamePane
	// Rename Pane's.
	paletteRename
	paletteRenamePane
	// paletteTabs is Move Pane to Tab…'s, of the window's other tabs.
	paletteTabs
	// palettePrompt asks the question an action's rex.ui asks (prompt.go).
	palettePrompt
	// paletteDirectory is Go to Directory…'s, of folders, and
	// paletteInsertPath Insert Path…'s, of files and folders (paths.go).
	paletteDirectory
	paletteInsertPath
	// paletteHosts is Switch Host's, of the hosts, paletteAddHost and
	// paletteRemoveHost Add Remote Host…'s and Remove Host…'s,
	// paletteConnectHost and paletteDisconnectHost Connect Host…'s and
	// Disconnect Host…'s, paletteNewOnHost New Session on Host…'s, and
	// paletteForward Forward Port…'s (remote.go).
	paletteHosts
	paletteAddHost
	paletteRemoveHost
	paletteConnectHost
	paletteDisconnectHost
	paletteNewOnHost
	paletteForward
	// paletteThemes is Change Theme…'s, of the themes of the appearance
	// shown (themes.go).
	paletteThemes
	// paletteSwitcher is Rex's New Quick Switcher, and paletteValues a
	// setting's values (switcher.go).
	paletteSwitcher
	paletteValues
)

// togglePalette opens the palette listing kind, or closes it when it
// already does.
func (a *App) togglePalette(kind paletteKind) {
	if a.paletteOpen {
		a.cancelPrompt()
		if a.paletteFor == kind {
			a.paletteOpen = false
			if t := a.tab(); t != nil {
				a.focusReq = t.Focus
			}
			return
		}
	}
	a.paletteOpen, a.paletteFor, a.paletteQuery, a.paletteSel, a.paletteWhy = true, kind, "", 0, ""
	switch kind {
	case paletteSessions:
		a.paletteSessions = a.worldSessions()
		a.paletteSel = currentIn(a.paletteSessions, a.session)
	case paletteHosts, paletteAddHost, paletteRemoveHost, paletteConnectHost, paletteNewOnHost:
		go a.loadHosts() // it asks the network
	}
	a.focusReq = nil // the palette's field keeps the focus
}

// paletteItem is a row of the palette.
type paletteItem struct {
	// title is the row's text, detail fainter text after it, and keys
	// what the right shows: an action's first shortcut, or the like.
	title, detail, keys string
	// group heads the rows it starts; glyph is the leading icon's name.
	group, glyph string
	run          func()
	// path is the file or folder the row stands for, and complete what
	// Tab completes the query to (paths.go).
	path, complete string
	// host names the host heading the row sits under, and state is a
	// program's state and age, as "Done 1d".
	host, state string
	// more marks a row that opens another page, with a chevron.
	more bool
	// bind starts recording a shortcut for the row's action.
	bind func()
	// conn is the host of the row's heading, whose button creates a
	// session on it.
	conn *hostConn
	// pinned rows stay below the list, which scrolls.
	pinned bool
	// tab is a tab the row shows, with its tiles and indicator.
	tab *Tab
	// current marks the session shown, with a check.
	current bool
	// rec is the program status record state comes from.
	rec *statusRecord
}

// pageActions are the actions that open a page of the palette, whose
// rows end in a › as Rex's do (presentsPage).
// Inferred: Rex's Rename Tab has one too; GoRex's renames in the sidebar.
var pageActions = map[string]bool{
	"client.shortcuts.edit": true, "session.new.on_host": true, "session.switch": true, "session.rename": true,
	"client.host.switch": true, "client.host.add": true, "client.host.remove": true, "client.host.disconnect": true,
	"client.host.connect": true, "client.host.forward_port": true, "client.theme.change": true,
	"pane.move_to_tab": true, "pane.go_to_directory": true, "pane.go_to": true, "pane.view_activity": true,
	"pane.insert_path": true, "pane.rename": true,
}

// paletteItems are the rows the palette lists, for what it lists and the
// query typed.
func (a *App) paletteItems() []paletteItem {
	q := strings.ToLower(strings.TrimSpace(a.paletteQuery))
	match := func(s string) bool { return q == "" || fuzzy(strings.ToLower(s), q) }
	switch a.paletteFor {
	case palettePrompt:
		return a.promptItems(match)
	case paletteGoTo:
		return a.goToItems(match)
	case paletteActivity:
		return a.activityItems(match)
	case paletteDirectory, paletteInsertPath:
		return a.pathItems(match)
	case paletteHosts, paletteAddHost, paletteRemoveHost, paletteConnectHost, paletteDisconnectHost, paletteNewOnHost, paletteForward:
		return a.remoteItems(match)
	case paletteThemes:
		return a.themeItems(match)
	case paletteSwitcher:
		return a.switcherItems(match)
	case paletteValues:
		if a.valueSetting.kind == numberSetting {
			return nil // typed
		}
		return a.valueItems(match)
	case paletteTabs:
		var items []paletteItem
		for _, t := range a.tabs {
			name, detail := t.label()
			if t == a.tab() || !match(name+" "+detail) {
				continue
			}
			items = append(items, paletteItem{title: name, detail: detail, glyph: "command", tab: t, run: func() { a.movePaneToTab(t) }})
		}
		return items
	case paletteSessions:
		var items []paletteItem
		for _, ss := range a.paletteSessions {
			if !match(ss.Label) {
				continue
			}
			it := paletteItem{title: ss.Label, host: ss.hostName(), conn: a.hostOf(ss.ID), current: ss.ID == a.session,
				run: func() { a.goToSession(ss.ID) }}
			if a.shownIn(ss.ID) != nil {
				it.detail = "in another window"
			}
			items = append(items, it)
		}
		name := strings.TrimSpace(a.paletteQuery)
		return append(items,
			paletteItem{title: "New Session", detail: name, glyph: "plus", pinned: true, run: func() {
				a.newSessionHere(a.hostConn)
				if name != "" {
					a.renameSession(name)
				}
			}},
			paletteItem{title: "Add Remote Host", glyph: "globe", pinned: true, run: func() { a.togglePalette(paletteAddHost) }})
	case paletteActions, paletteShortcut:
		return a.commandItems(q, match)
	}
	return nil // paletteRename and paletteRenamePane take typed text alone
}

// commandItems are the command palette's rows, and Change Shortcut…'s:
// the actions, and the configuration file's, after the sessions and tabs
// a search of the command palette finds.
func (a *App) commandItems(q string, match func(string) bool) []paletteItem {
	actionsPage := a.paletteFor == paletteActions
	searching := actionsPage && q != ""
	var items []paletteItem
	group := ""
	if searching {
		items = a.searchItems(match)
		group = "Commands"
	}
	for _, act := range actions {
		if needsArgs(act) {
			continue
		}
		it := paletteItem{title: act.title, keys: a.firstKey(act.name), group: group, more: pageActions[act.name] && actionsPage,
			run:  a.choose(act.name, act.title, func() { act.run(a, nil) }),
			bind: func() { a.recording = &recording{act.name, act.title} }}
		if actionsPage {
			if st := settingNamed(strings.TrimPrefix(act.name, "client.setting.")); st != nil {
				a.settingRow(&it, st)
			}
		}
		if match(it.title) || match(act.title) || match(act.name) {
			items = append(items, it)
		}
	}
	for _, sa := range a.serverActions {
		required, _ := sa.Args["required"].([]any)
		if sa.Kind != "lua" || len(required) > 0 || !(match(sa.Title) || match(sa.Name) || match(sa.Keywords)) {
			continue
		}
		items = append(items, paletteItem{title: sa.Title, keys: a.firstKey(sa.Name), group: group,
			run:  a.choose(sa.Name, sa.Title, func() { a.runAction(sa.Name, nil, "palette") }),
			bind: func() { a.recording = &recording{sa.Name, sa.Title} }})
	}
	// Commands whose title has the query as typed come before those that
	// only match its letters in order.
	if first := slices.IndexFunc(items, func(it paletteItem) bool { return it.group == "Commands" }); searching && first >= 0 {
		slices.SortStableFunc(items[first:], func(x, y paletteItem) int {
			return b2i(!strings.Contains(strings.ToLower(x.title), q)) - b2i(!strings.Contains(strings.ToLower(y.title), q))
		})
	}
	return items
}

// b2i is 1 for true and 0 for false.
func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// choose is what choosing an action in the palette does: run it, or in
// Change Shortcut…'s, record its shortcut.
func (a *App) choose(name, title string, run func()) func() {
	if a.paletteFor != paletteShortcut {
		return run
	}
	return func() { a.recording = &recording{name, title} }
}

// needsArgs reports whether the action takes an argument it cannot go
// without.
func needsArgs(act *action) bool {
	required, _ := act.args["required"].([]string)
	return len(required) > 0 && !act.bare
}

// fuzzy reports whether q is in s, or its letters are, in order.
func fuzzy(s, q string) bool {
	if strings.Contains(s, q) {
		return true
	}
	j := 0
	for _, r := range s {
		if j < len(q) && byte(r) == q[j] {
			j++
		}
	}
	return j == len(q)
}

// solidAccent is a palette's solid accent, Rex's accentSolid, or its
// accent where it has none (GoRex's derived themes).
func solidAccent(pal semantic) ui.Color {
	if c, ok := pal["accentSolid"]; ok {
		return c
	}
	return pal["accent"]
}

// paletteInk are the colours of the palette's rows, neutral rather than
// the theme's, as Rex's draws them (the user's shot, dark, over
// #262626): titles #f5f5f5, key hints, states and host headings #888888,
// the › and the host's symbol #686868; white over the selected row's
// accent, its hints #e4c9c1 and its › #f3e5e1. Light's are inferred.
type paletteInk struct{ title, hint, faint ui.Color }

func paletteInkOf(dark, selected bool) paletteInk {
	switch {
	case selected:
		w := ui.RGB(255, 255, 255)
		return paletteInk{w, w.Alpha(0.7), w.Alpha(0.9)}
	case dark:
		return paletteInk{ui.RGBA(255, 255, 255, 0.95), ui.RGBA(255, 255, 255, 0.45), ui.RGBA(255, 255, 255, 0.3)}
	}
	return paletteInk{ui.RGBA(0, 0, 0, 0.85), ui.RGBA(0, 0, 0, 0.5), ui.RGBA(0, 0, 0, 0.35)}
}

// paletteRule is the line above the palette's footer and pinned rows:
// white at 0.05 in dark (the shot's #313131 over #262626), black in
// light (inferred), as the field's fill.
func paletteRule(dark bool) ui.Color {
	if dark {
		return ui.RGBA(255, 255, 255, 0.05)
	}
	return ui.RGBA(0, 0, 0, 0.05)
}

// paletteState draws a row's state as Rex's switcher does (the user's
// shot): a working program's dots, a blocked one's "Blocked" pill, 16
// tall, else the state and its age, as "Done 1d", at 12 points.
// Inferred: a failed program's state in words, as done's.
func paletteState(c *ui.Context, k *colors, it paletteItem, ink paletteInk, dark bool) {
	switch r := it.rec; {
	case r != nil && r.State == "working" && r.Progress == nil:
		workingDots(c, k)
	case r != nil && r.State == "blocked":
		// the shot: #3f3f3f behind #c8c8c8 over #262626
		fill, text := ui.RGBA(255, 255, 255, 0.12), ui.RGBA(255, 255, 255, 0.72)
		if !dark {
			fill, text = ui.RGBA(0, 0, 0, 0.06), ui.RGBA(0, 0, 0, 0.6)
		}
		ui.Text(c, states[rank(r.State)].title).FontSize(11).FontWeight(500).LineHeight(16.0/11).Padding(0, 4).Radius(5).Background(fill).TextColor(text).Shrink(0)
	case it.state != "":
		ui.Text(c, it.state).FontSize(12).TextColor(ink.hint).Shrink(0)
	}
}

// paletteHostHeading heads a host's rows as Rex's switchers do
// (SessionPopupHeadingView; the user's shot): the host's symbol 8 in and
// its name, dim, and at the right a button that creates a session on it,
// the sidebar's New Session icon.
// Inferred: the button shown all the time; Rex's is made lazily.
func (a *App) paletteHostHeading(c *ui.Context, k *colors, it paletteItem) {
	ink := paletteInkOf(c.Theme().Dark, false)
	ui.Row(c.Key("host "+it.host)).Height(28).Padding(0, 8, 0, 6).Gap(4).AlignItems(ui.Center).Label("Host " + it.host).Children(func() {
		ui.Icon(c, icon(a.hostGlyph(it.conn))).Size(22, 22).TextColor(ink.faint)
		ui.Text(c, it.host).FontSize(12).FontWeight(500).TextColor(ink.hint).SingleLine().Ellipsis("…").Grow(1).MinWidth(0)
		if h := it.conn; h != nil && h.client != nil {
			if iconButton(c, k, "stack-plus", "Create a session on "+it.host, 22, 17).Clicked() {
				a.paletteOpen = false
				a.later(c, func() { a.newSessionHere(h) })
			}
		}
	})
}

// palettePlaceholder is what the palette's field shows while it is empty.
func (a *App) palettePlaceholder() string {
	if a.prompt != nil && a.paletteFor == palettePrompt {
		return a.prompt.p.Placeholder
	}
	if st := a.valueSetting; a.paletteFor == paletteValues {
		if st.kind == numberSetting {
			return fmt.Sprintf("Type a value from %g to %g", st.lo, st.hi)
		}
		return "Select " + st.act
	}
	// The switcher's sessions ask what Change Session…'s do (the user's shot).
	if a.paletteFor == paletteSwitcher && a.switcherView == switchSessions {
		return "Filter or create..."
	}
	return map[paletteKind]string{
		paletteActions:        "Search commands, sessions, and tabs",
		paletteSwitcher:       "Search sessions, tabs, and panes", // Rex's Go to Anything's; its sessions' below
		paletteShortcut:       "Type the name of the action whose shortcut to change…",
		paletteGoTo:           "Search sessions, tabs, and panes",
		paletteActivity:       "Type the name of a program or what it says…",
		paletteDirectory:      "Type the path of a folder…",
		paletteInsertPath:     "Type the path of a file or folder…",
		paletteSessions:       "Filter or create...", // Rex's session switcher's, its three dots too
		paletteRename:         "Type a new session name",
		paletteRenamePane:     "Type a new pane name",
		paletteTabs:           "Type the name of the tab to move the pane to…",
		paletteHosts:          "Type the name of a host…",
		paletteAddHost:        "Type the host's address, or its server's socket path",
		paletteRemoveHost:     "Type the name of the host to remove…",
		paletteConnectHost:    "Type the name of the host to connect…",
		paletteDisconnectHost: "Type the name of the host to disconnect…",
		paletteNewOnHost:      "Choose a host", // Rex's words
		paletteForward:        "Port, host:port or URL on " + a.hostName(),
		paletteThemes:         "Type the name of a theme…",
	}[a.paletteFor]
}

// palette draws the palette over the window while it is open.
func (a *App) palette(c *ui.Context, k *colors) {
	if !a.paletteOpen {
		return
	}
	items := a.paletteItems()
	placeholder := a.palettePlaceholder()
	kind := a.paletteFor
	// Typing takes text alone, with no list.
	typing := kind == paletteRename || kind == paletteRenamePane || a.promptIsText() ||
		kind == paletteValues && a.valueSetting.kind == numberSetting
	hostHead, groupHead := make([]bool, len(items)), make([]bool, len(items))
	headers := 0
	for i, it := range items {
		first := i == 0
		hostHead[i] = it.host != "" && (first || it.host != items[i-1].host)
		groupHead[i] = it.group != "" && (first || it.group != items[i-1].group || it.host != items[i-1].host)
		headers += b2i(hostHead[i]) + b2i(groupHead[i])
	}
	a.paletteSel = min(max(a.paletteSel, 0), max(len(items)-1, 0))
	pinned := slices.IndexFunc(items, func(it paletteItem) bool { return it.pinned })
	if pinned < 0 {
		pinned = len(items)
	}

	_, winH := c.Size()
	room := min(max(winH-156, 84), 460) - 2
	if kind == paletteSwitcher {
		room -= 28 // the switcher's bar
	}
	if kind == paletteActions && len(items) > 0 {
		room -= 34 // the footer
	}
	if n := len(items) - pinned; n > 0 {
		room -= 28*float32(n) + 11
	}
	content := 28*float32(max(pinned, 1)) + 28*float32(headers) + 10
	listH := min(content, room)
	if room < 84 {
		listH = min(content, 84)
	}
	width := float32(330)
	if kind == paletteSwitcher || kind == paletteSessions {
		width = 520
	}
	dark := c.Theme().Dark
	reveal := false

	row := func(i int, it paletteItem) {
		selected := i == a.paletteSel
		ink := paletteInkOf(dark, selected)
		rk := k
		e := ui.Row(c.Key(i)).Height(28).PaddingX(10).Gap(10).Radius(8).AlignItems(ui.Center).Cursor(ui.CursorPointer)
		if selected {
			e.Background(k.rowSel)
			// The indicator and state draw in textMuted: white here.
			sel := *k
			sel.textMuted = ink.title
			rk = &sel
			if reveal {
				e.ScrollIntoView()
			}
		} else if e.Hovered() {
			e.Background(k.hover)
		}
		if e.Clicked() {
			a.paletteOpen = false
			it.run()
		}
		e.Children(func() {
			switch {
			case it.tab != nil:
				a.tiles(c, k, it.tab, selected, true)
			case it.glyph != "":
				ui.Box(c).Size(20, 20).Shrink(0).Center().Children(func() {
					ui.Icon(c, icon(it.glyph)).Size(15, 15).TextColor(ink.hint)
				})
			}
			ui.Text(c, it.title).FontSize(13).TextColor(ink.title).SingleLine().Ellipsis("…").Shrink(0.3).MinWidth(0)
			if it.detail != "" {
				ui.Text(c, it.detail).FontSize(13).TextColor(ink.hint).SingleLine().Ellipsis("…").Shrink(1).MinWidth(0)
			}
			ui.Spacer(c)
			if it.tab != nil {
				a.tabIndicator(c, rk, it.tab)
			}
			paletteState(c, rk, it, ink, dark)
			if it.keys != "" {
				ui.Text(c, it.keys).FontSize(13).TextColor(ink.hint).Shrink(0)
			}
			if it.more {
				ui.Icon(c, icon("chevron-right")).Size(15, 15).Margin(0, -3, 0, 0).TextColor(ink.faint).Label("Opens a page")
			}
			if checks := kind == paletteSessions || kind == paletteSwitcher && a.switcherView == switchSessions; checks && !it.pinned {
				ui.Row(c).Width(20).Shrink(0).Justify(ui.End).Children(func() {
					if it.current {
						ui.Icon(c, icon("check")).Size(14, 14).TextColor(ink.title).Label("Current session")
					}
				})
			}
		})
	}

	ui.DialogBase(c, &a.paletteOpen, func(backdrop, panel ui.Element) {
		backdrop.Background(k.backdrop).Justify(ui.Start).Padding(76, 0, 0, 0)
		panel.Width(width).Radius(16).Background(k.panel).Border(1, k.panelBorder).Role(ui.RoleGroup).Label("Palette").
			Shadow(0, 24, 60, -8, ui.RGBA(0, 0, 0, 0.28)).Shadow(0, 2, 6, 0, ui.RGBA(0, 0, 0, 0.06)).Clip()
		panel.Children(func() {
			if head := a.promptHeader(); head != "" {
				ui.Text(c, head).Padding(12, 16, 0, 16).FontSize(12).FontWeight(600).TextColor(k.textMuted).SingleLine().Ellipsis("…")
				if a.prompt.message != "" {
					ui.Text(c, a.prompt.message).Padding(4, 16, 0, 16).FontSize(12.5).TextColor(k.text)
				}
			}
			field := ui.RGBA(0, 0, 0, 0.05)
			if dark {
				field = ui.RGBA(255, 255, 255, 0.1)
			}
			ui.Row(c).Margin(5).Height(30).Padding(0, 8, 0, 10).Gap(7).Radius(8).Background(field).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, icon("search")).Size(13, 13).TextColor(k.textFaint)
				in := ui.TextInputBase(c, &a.paletteQuery).Grow(1).FontSize(13).Placeholder(placeholder).AutoFocus()
				if a.promptIsText() && a.prompt.secret {
					in.Password()
				}
				if in.Changed() {
					a.paletteSel, reveal = 0, true
				}
				if a.paletteQuery != "" && iconButton(c, k, "circle-x", "Clear", 18, 15).Clicked() {
					a.paletteQuery, a.paletteSel = "", 0
				}
				if to, _, ok := listKeys(in, a.paletteSel, len(items), int(listH)/28); ok {
					a.paletteSel, reveal = to, true
				}
				a.pathKeys(c, in, items)
				a.switcherKeys(c)
				if kind == paletteActions && len(items) > 0 {
					a.bindKey(c, in, items[a.paletteSel])
				}
				if !in.Submitted() {
					return
				}
				query := a.paletteQuery
				switch {
				case kind == paletteValues && typing:
					a.paletteOpen = false
					a.setTypedValue(query)
				case kind == paletteRename:
					a.paletteOpen = false
					a.renameSession(strings.TrimSpace(query))
				case kind == paletteRenamePane:
					a.paletteOpen = false
					a.renamePane(strings.TrimSpace(query))
				case a.promptIsText():
					a.paletteOpen = false
					a.answerPrompt(map[string]any{"text": query})
				case len(items) > 0:
					a.paletteOpen = false
					items[a.paletteSel].run()
				}
			})
			if typing {
				return
			}
			if kind == paletteSwitcher {
				a.switcherBar(c, k)
			}
			ui.Scroll(c).Height(listH).Padding(5).Children(func() {
				if pinned == 0 {
					why := a.paletteWhy
					switch {
					case why != "":
					case kind == paletteGoTo || kind == paletteSwitcher:
						why = "No Matching Panes"
					default:
						why = "No Results"
					}
					ui.Text(c, why).FontSize(13).TextColor(k.textFaint).Padding(14)
				}
				for i, it := range items[:pinned] {
					if hostHead[i] {
						a.paletteHostHeading(c, k, it)
					}
					if groupHead[i] {
						ui.Text(c.Key("group "+it.host+" "+it.group), it.group).Height(28).Padding(8, 10, 0, 10).
							FontSize(11.5).FontWeight(600).TextColor(k.textFaint)
					}
					row(i, it)
				}
			})
			if pinned < len(items) {
				ui.Column(c).Padding(5).BorderWidth(1, 0, 0, 0).BorderColor(paletteRule(dark)).Children(func() {
					for i := pinned; i < len(items); i++ {
						row(i, items[i])
					}
				})
			}
			if kind == paletteActions && len(items) > 0 {
				a.paletteFooter(c, k, items[a.paletteSel])
			}
		})
	})

	// However it closed, closing without an answer cancels a question.
	if !a.paletteOpen {
		a.cancelPrompt()
		if t := a.tab(); t != nil && a.focusReq == nil && a.recording == nil {
			a.focusReq = t.Focus
		}
	}
}
