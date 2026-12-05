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

// menu builds the menu bar, whose items run actions in the front window.
// An item shows its action's first key the action owns, and the menu runs
// it; on macOS only Command keys go on menus, as Control-Tab never did.
// Windows, whose windows of native UI run no menu shortcuts, leaves every
// key to shortcuts.
func (a *App) menu() *mygo.Menu {
	a.menuKeys = map[string]bool{}
	item := func(name, label string, b *binding) *mygo.MenuItem {
		act := actionNamed(name)
		if label == "" {
			label = act.title
		}
		var args map[string]any
		if b != nil {
			args = b.args
		}
		var accel string
		for _, k := range a.keysOf(name, args) {
			if runtime.GOOS != "darwin" || strings.Contains(k, "cmd") {
				accel = k
				break
			}
		}
		if accel != "" && runtime.GOOS != "windows" {
			a.menuKeys[accel] = true
		}
		return &mygo.MenuItem{Label: label, Accelerator: accelerator(accel), Click: func(*mygo.MenuItem, *mygo.Window) {
			w := a.front()
			if w == nil {
				// With no window, an action that opens one opens the app's.
				if slices.Contains([]string{"client.tab.new", "client.window.new", "session.new"}, name) {
					mygo.RunOnMain(a.shared.open)
				}
				return
			}
			if w.recording != nil && accel != "" {
				w.do(func() { w.takeMenuKey(accel) })
				return
			}
			w.run(act, args)
		}}
	}
	tabItems := []*mygo.MenuItem{item("client.tab.next", "", nil), item("client.tab.previous", "", nil), mygo.Separator()}
	for _, b := range keysOf("client.tab.goto") {
		tabItems = append(tabItems, item(b.action, fmt.Sprintf("Show Tab %v", b.args["index"]), &b))
	}
	appearance := func(label, v string) *mygo.MenuItem {
		return &mygo.MenuItem{Label: label, Type: mygo.MenuItemRadio, Checked: prefs.Appearance == v, Click: func(*mygo.MenuItem, *mygo.Window) {
			a.setAppearance(v)
		}}
	}
	return mygo.NewMenu([]*mygo.MenuItem{
		{Role: mygo.RoleAppMenu, Submenu: []*mygo.MenuItem{
			{Role: mygo.RoleAbout}, mygo.Separator(),
			item("client.settings", "", nil), mygo.Separator(),
			{Role: mygo.RoleServices}, mygo.Separator(),
			{Role: mygo.RoleHide}, {Role: mygo.RoleHideOthers}, {Role: mygo.RoleUnhide}, mygo.Separator(),
			{Role: mygo.RoleQuit},
		}},
		{Label: "Shell", Submenu: []*mygo.MenuItem{
			item("client.window.new", "", nil),
			item("client.tab.new", "", nil),
			mygo.Separator(),
			item("pane.split.left", "", nil),
			item("pane.split.right", "", nil),
			item("pane.split.up", "", nil),
			item("pane.split.down", "", nil),
			item("pane.split.auto", "", nil),
			mygo.Separator(),
			item("client.close", "", nil),
			item("client.tab.close", "", nil),
			item("client.window.close", "", nil),
			mygo.Separator(),
			item("client.onboarding", "", nil),
			item("client.agents.setup", "", nil),
			mygo.Separator(),
			item("client.diagnostics", "", nil),
			item("client.version.copy", "", nil),
			item("client.debug.copy", "", nil),
			item("client.server.restart", "", nil),
		}},
		{Label: "Session", Submenu: []*mygo.MenuItem{
			item("session.new", "", nil),
			item("session.switch", "", nil),
			item("session.next", "", nil),
			item("session.previous", "", nil),
			mygo.Separator(),
			item("session.rename", "", nil),
			item("session.close", "", nil),
			item("session.undo_close", "", nil),
		}},
		{Label: "Edit", Submenu: []*mygo.MenuItem{
			{Role: mygo.RoleUndo},
			{Role: mygo.RoleRedo},
			mygo.Separator(),
			{Role: mygo.RoleCut},
			{Role: mygo.RoleCopy},
			{Role: mygo.RolePaste},
			{Role: mygo.RoleSelectAll},
			mygo.Separator(),
			{Label: "Find", Submenu: []*mygo.MenuItem{
				item("client.find.open", "", nil), item("client.find.next", "", nil), item("client.find.previous", "", nil),
			}},
			item("pane.copy_mode.enter", "", nil),
		}},
		{Label: "View", Submenu: []*mygo.MenuItem{
			item("client.palette.toggle", "", nil),
			item("pane.go_to", "", nil),
			item("pane.go_to_directory", "", nil),
			item("pane.insert_path", "", nil),
			item("pane.insert_file", "", nil),
			item("pane.view_activity", "", nil),
			item("client.quick_look", "", nil),
			mygo.Separator(),
			item("pane.zoom", "", nil),
			item("pane.balance", "", nil),
			mygo.Separator(),
			{Label: "Focus", Submenu: []*mygo.MenuItem{
				item("pane.focus.left", "", nil), item("pane.focus.right", "", nil), item("pane.focus.up", "", nil), item("pane.focus.down", "", nil),
				item("pane.focus_next", "", nil), item("pane.focus_previous", "", nil),
			}},
			{Label: "Move", Submenu: []*mygo.MenuItem{
				item("pane.move.left", "", nil), item("pane.move.right", "", nil), item("pane.move.up", "", nil), item("pane.move.down", "", nil),
				mygo.Separator(),
				item("pane.move_to_new_tab", "", nil), item("pane.move_to_tab", "", nil),
			}},
			mygo.Separator(),
			item("client.sidebar.toggle", "", nil),
			item("client.tab_style.toggle", "", nil),
			item("client.sidebar.activity.toggle", "", nil),
			item("client.sidebar.activity.by_session", "", nil),
			item("client.sidebar.activity.by_priority", "", nil),
			item("client.sidebar.filter.focus", "", nil),
			item("client.notice.dismiss", "", nil),
			mygo.Separator(),
			item("client.font.increase", "", nil),
			item("client.font.decrease", "", nil),
			item("client.font.reset", "", nil),
			{Label: "Appearance", Submenu: []*mygo.MenuItem{
				appearance("System", ""),
				appearance("Light", "light"),
				appearance("Dark", "dark"),
				mygo.Separator(),
				item("client.appearance.switch_mode", "", &binding{args: map[string]any{"mode": "toggle"}}),
				item("client.theme.change", "", nil),
				item("client.theme.import", "Import Theme File…", nil),
			}},
			mygo.Separator(),
			item("client.window.fullscreen.toggle", "", nil),
			item("client.visibility.toggle", "", nil),
			item("client.quick_terminal.toggle", "", nil),
			{Role: mygo.RoleToggleDevTools, Label: "Inspector", Hidden: !mygo.IsDev()},
		}},
		{Label: "Tabs", Submenu: append(tabItems, mygo.Separator(), item("client.tab.rename", "", nil),
			item("client.tab.move.backward", "", nil), item("client.tab.move.forward", "", nil),
			item("client.tab.move_to_new_window", "", nil),
			item("client.tab.move_to_previous_session", "", nil), item("client.tab.move_to_next_session", "", nil),
			mygo.Separator(), item("client.tab.mute", "", nil), item("client.tab.unread", "", nil),
			mygo.Separator(), item("client.tab.close_others", "", nil))},
		{Role: mygo.RoleWindowMenu},
	})
}

// do changes the state on the main thread, from a menu, and draws.
func (a *App) do(fn func()) {
	if a.win == nil {
		return
	}
	a.win.Update(fn)
}

// run runs an action of the menus in the window, on the main thread.
func (a *App) run(act *action, args map[string]any) {
	a.do(func() {
		if a.win != nil {
			act.run(a, args)
		}
	})
}

// closeAny closes the focused pane, else the tab, else the window.
func (a *App) closeAny() {
	switch t := a.tab(); {
	case t != nil && t.Focus != nil:
		a.closePane(t.Focus)
	case t != nil:
		a.closeTab(t)
	default:
		a.closeWindowNow()
	}
}

// closeWindowNow closes the window, but not while it asks before closing
// work (confirmClose): a close shortcut then closes nothing.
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
	if n == -1 {
		n = len(a.tabs)
	}
	if err == nil && n >= 1 && len(a.tabs) > 0 {
		a.selectTab(min(n, len(a.tabs)) - 1)
	}
}

// focusNext moves the focus with the server's session.focus_next_pane or
// session.focus_previous_pane.
func (a *App) focusNext(method string, params map[string]any) {
	if a.call(method, params, nil) != nil {
		return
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
	if err := a.client.Call("server.config_reload", map[string]any{}, &out); err != nil {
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

func (a *App) closeFocused() {
	if t := a.tab(); t != nil && t.Focus != nil {
		a.closePane(t.Focus)
	}
}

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

func (a *App) startRename() {
	if t := a.tab(); t != nil {
		a.renaming, a.renameText, a.renameFocus = t, t.Name, false
		a.focusReq = nil // the field takes the focus
		// The sidebar layout names the tab in the sidebar.
		a.noSidebar = a.noSidebar && tabsOnTop()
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
	// paletteRemoveHost Add Remote Host…'s and Remove Host…'s, and
	// paletteForward Forward Port…'s (remote.go).
	paletteHosts
	paletteAddHost
	paletteRemoveHost
	paletteForward
	// paletteThemes is Change Theme…'s, of the themes of the appearance
	// shown (themes.go).
	paletteThemes
	// paletteSwitcher is Rex's New Quick Switcher, and paletteValues a
	// setting's values (switcher.go).
	paletteSwitcher
	paletteValues
)

// togglePalette opens the palette of a kind, or closes it when that one
// is open.
func (a *App) togglePalette(kind paletteKind) {
	if a.paletteOpen {
		a.cancelPrompt()
	}
	if a.paletteOpen && a.paletteFor == kind {
		a.paletteOpen = false
		if t := a.tab(); t != nil {
			a.focusReq = t.Focus
		}
		return
	}
	a.paletteOpen, a.paletteFor, a.paletteQuery, a.paletteSel, a.paletteWhy = true, kind, "", 0, ""
	if kind == paletteSessions {
		a.paletteSessions = a.sessions()
	}
	if kind == paletteHosts || kind == paletteAddHost || kind == paletteRemoveHost {
		go a.loadHosts()
	}
	a.focusReq = nil // the palette takes the focus
}

// paletteItem is a row of the palette: an action under its group, or a
// pane to go to.
type paletteItem struct {
	title, detail, keys string
	group, glyph        string
	run                 func()
	// path is the file or folder of a row of paths, and complete the
	// query Tab completes it to.
	path, complete string
	// host is the host the row's group is under; state the program's
	// state and age; more that choosing opens a list (›); bind records
	// the row's action's shortcut, as Change Keybinding does.
	host, state string
	more        bool
	bind        func()
}

// paletteItems are the command palette's actions, in Rex's groups, Go to
// Anything's sessions, tabs and panes, or Change Session…'s sessions.
// shortcut: the palette leaves out actions that need arguments.
func (a *App) paletteItems() []paletteItem {
	var items []paletteItem
	q := strings.ToLower(strings.TrimSpace(a.paletteQuery))
	match := func(s string) bool { return q == "" || fuzzy(strings.ToLower(s), q) }
	switch a.paletteFor {
	case paletteRename, paletteRenamePane:
		return nil
	case palettePrompt:
		return a.promptItems(match)
	case paletteGoTo:
		return a.goToItems(match)
	case paletteActivity:
		return a.activityItems(match)
	case paletteDirectory, paletteInsertPath:
		return a.pathItems(match)
	case paletteHosts, paletteAddHost, paletteRemoveHost, paletteForward:
		return a.remoteItems(match)
	case paletteThemes:
		return a.themeItems(match)
	case paletteSwitcher:
		return a.switcherItems(match)
	case paletteValues:
		if a.valueSetting.kind == numberSetting {
			return nil
		}
		return a.valueItems(match)
	case paletteTabs:
		for _, t := range a.tabs {
			name, detail := t.label()
			if t == a.tab() || !match(name+" "+detail) {
				continue
			}
			items = append(items, paletteItem{title: name, detail: detail, glyph: "command", run: func() { a.movePaneToTab(t) }})
		}
		return items
	case paletteSessions:
		for _, s := range a.paletteSessions {
			if !match(s.Label) {
				continue
			}
			detail := ""
			if s.ID == a.session {
				detail = "this window's"
			}
			if a.shownIn(s.ID) != nil {
				detail = "in another window"
			}
			items = append(items, paletteItem{title: s.Label, detail: detail, glyph: "command", run: func() { a.goToSession(s.ID) }})
		}
		return items
	case paletteActions, paletteShortcut:
		// Rex's palette searches the sessions and tabs too, and lists
		// what it finds first, then its commands under one heading.
		searching := a.paletteFor == paletteActions && q != ""
		if searching {
			items = a.searchItems(match)
		}
		group := func(g string) string {
			if searching {
				return "Commands"
			}
			return g
		}
		for _, act := range actions {
			if needsArgs(act) {
				continue
			}
			it := paletteItem{title: act.title, keys: a.firstKey(act.name), group: group(act.group), glyph: "command", run: a.choose(act.name, act.title, func() { act.run(a, nil) }),
				bind: func() { a.recording = &recording{act.name, act.title} }}
			if st := settingNamed(strings.TrimPrefix(act.name, "client.setting.")); st != nil && a.paletteFor == paletteActions {
				a.settingRow(&it, st)
			}
			if match(it.title) || match(act.title) || match(act.name) {
				items = append(items, it)
			}
		}
		// Then the configuration file's actions, under their categories.
		for _, sa := range a.serverActions {
			required, _ := sa.Args["required"].([]any)
			if sa.Kind != "lua" || len(required) > 0 || !(match(sa.Title) || match(sa.Name) || match(sa.Keywords)) {
				continue
			}
			items = append(items, paletteItem{title: sa.Title, keys: a.firstKey(sa.Name), group: group(sa.Category), glyph: "command",
				run:  a.choose(sa.Name, sa.Title, func() { a.runAction(sa.Name, nil, "palette") }),
				bind: func() { a.recording = &recording{sa.Name, sa.Title} }})
		}
		// Searching, the commands whose titles hold what is typed come
		// before those that only spell it out.
		if i := slices.IndexFunc(items, func(it paletteItem) bool { return it.group == "Commands" }); searching && i >= 0 {
			slices.SortStableFunc(items[i:], func(x, y paletteItem) int {
				return b2i(!strings.Contains(strings.ToLower(x.title), q)) - b2i(!strings.Contains(strings.ToLower(y.title), q))
			})
		}
		return items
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

// fuzzy reports whether the letters of q appear in s, in order.
func fuzzy(s, q string) bool {
	if strings.Contains(s, q) {
		return true
	}
	i := 0
	for _, r := range s {
		if i < len(q) && byte(r) == q[i] {
			i++
		}
	}
	return i == len(q)
}

// palette draws the command palette or Go to Anything, over the window.
func (a *App) palette(c *ui.Context, k *colors) {
	if !a.paletteOpen {
		return
	}
	items := a.paletteItems()
	placeholder := map[paletteKind]string{
		paletteActions:    "Search commands, sessions, and tabs",
		paletteSwitcher:   "Search sessions, tabs, and panes…",
		paletteShortcut:   "Type the name of the action whose shortcut to change…",
		paletteGoTo:       "Type the name of a session, tab or pane…",
		paletteActivity:   "Type the name of a program or what it says…",
		paletteDirectory:  "Type the path of a folder…",
		paletteInsertPath: "Type the path of a file or folder…",
		paletteSessions:   "Type the name of a session…",
		paletteRename:     "Type a new session name",
		paletteRenamePane: "Type a new pane name",
		paletteTabs:       "Type the name of the tab to move the pane to…",
		paletteHosts:      "Type the name of a host…",
		paletteAddHost:    "Type the host's address, or its server's socket path",
		paletteRemoveHost: "Type the name of the host to remove…",
		paletteForward:    "Port, host:port or URL on " + a.hostName(),
		paletteThemes:     "Type the name of a theme…",
	}[a.paletteFor]
	if a.prompt != nil && a.paletteFor == palettePrompt {
		placeholder = a.prompt.p.Placeholder
	}
	typing := a.paletteFor == paletteRename || a.paletteFor == paletteRenamePane || a.promptIsText()
	if st := a.valueSetting; a.paletteFor == paletteValues {
		placeholder = "Select " + st.act
		if st.kind == numberSetting {
			placeholder = fmt.Sprintf("Type a value from %g to %g", st.lo, st.hi)
			typing = true
		}
	}
	// A row heads its group, and its host above that, where they change.
	newHost := func(i int) bool { return items[i].host != "" && (i == 0 || items[i-1].host != items[i].host) }
	newGroup := func(i int) bool {
		return items[i].group != "" && (i == 0 || items[i-1].group != items[i].group || items[i-1].host != items[i].host)
	}
	headers := 0
	for i := range items {
		if newHost(i) {
			headers++
		}
		if newGroup(i) {
			headers++
		}
	}
	a.paletteSel = min(max(a.paletteSel, 0), max(len(items)-1, 0))
	was := a.paletteOpen
	// reveal scrolls the selection into view in the frame the keys or the
	// query move it, and only then, so that the wheel scrolls the list.
	reveal := false
	ui.DialogBase(c, &a.paletteOpen, func(backdrop, panel ui.Element) {
		backdrop.Background(k.backdrop).Justify(ui.Start).Padding(78, 0, 0, 0)
		panel.Width(560).MaxHeight(440).Radius(16).Background(k.panel).Border(1, k.panelBorder).
			Shadow(0, 24, 60, -8, ui.RGBA(0, 0, 0, 0.28)).Shadow(0, 2, 6, 0, ui.RGBA(0, 0, 0, 0.06)).Clip()
		if h := a.promptHeader(); h != "" {
			ui.Text(c, h).Padding(12, 16, 0, 16).FontSize(12).FontWeight(600).TextColor(k.textMuted).SingleLine().Ellipsis("…")
			if m := a.prompt.message; m != "" {
				ui.Text(c, m).Padding(4, 16, 0, 16).FontSize(12.5).TextColor(k.text)
			}
		}
		ui.Row(c).Padding(12, 16).Gap(10).AlignItems(ui.Center).BorderWidth(0, 0, 1, 0).BorderColor(k.panelBorder).Children(func() {
			ui.Icon(c, icon("search")).Size(17, 17).TextColor(k.textFaint)
			in := ui.TextInputBase(c, &a.paletteQuery).Grow(1).FontSize(15).Placeholder(placeholder).AutoFocus()
			if a.promptIsText() && a.prompt.secret {
				in.Password()
			}
			if in.Changed() {
				a.paletteSel, reveal = 0, true
			}
			// Vim Motions in List Search Fields: ⌃J and ⌃K move too.
			vim := on(prefs.ListVimMotions)
			if in.Shortcut(0, ui.KeyDown) || vim && in.Shortcut(ui.Ctrl, ui.KeyJ) {
				a.paletteSel, reveal = min(a.paletteSel+1, len(items)-1), true
			}
			if in.Shortcut(0, ui.KeyUp) || vim && in.Shortcut(ui.Ctrl, ui.KeyK) {
				a.paletteSel, reveal = max(a.paletteSel-1, 0), true
			}
			a.pathKeys(c, in, items)
			a.switcherKeys(c)
			if a.paletteFor == paletteActions && len(items) > 0 {
				a.bindKey(c, in, items[a.paletteSel])
			}
			switch {
			case in.Submitted() && a.paletteFor == paletteValues && typing:
				a.paletteOpen = false
				a.setTypedValue(a.paletteQuery)
			case in.Submitted() && a.paletteFor == paletteRename:
				a.paletteOpen = false
				a.renameSession(strings.TrimSpace(a.paletteQuery))
			case in.Submitted() && a.paletteFor == paletteRenamePane:
				a.paletteOpen = false
				a.renamePane(strings.TrimSpace(a.paletteQuery))
			case in.Submitted() && a.promptIsText():
				a.paletteOpen = false
				a.answerPrompt(map[string]any{"text": a.paletteQuery})
			case in.Submitted() && len(items) > 0:
				a.paletteOpen = false
				items[a.paletteSel].run()
			}
		})
		if typing {
			return // a name to type, no list
		}
		if a.paletteFor == paletteSwitcher {
			a.switcherBar(c, k)
		}
		listH := float32(min(max(len(items), 1)*34+headers*26+12, 384))
		ui.Scroll(c).Height(listH).Padding(6).Children(func() {
			if len(items) == 0 {
				why := "No matches"
				if a.paletteWhy != "" {
					why = a.paletteWhy
				}
				ui.Text(c, why).FontSize(13).TextColor(k.textFaint).Padding(14)
			}
			for i, it := range items {
				if newHost(i) {
					ui.Text(c.Key("host "+it.host), it.host).Height(26).Padding(8, 10, 0, 10).FontSize(12).FontWeight(700).TextColor(k.textMuted)
				}
				if newGroup(i) {
					ui.Text(c.Key("group "+it.host+" "+it.group), it.group).Height(26).Padding(8, 10, 0, 10).FontSize(11.5).FontWeight(600).TextColor(k.textFaint)
				}
				row := ui.Row(c.Key(i)).Height(34).Padding(0, 10).Gap(10).Radius(8).AlignItems(ui.Center).Cursor(ui.CursorPointer)
				if i == a.paletteSel {
					row.Background(k.panelSel)
					if reveal {
						row.ScrollIntoView()
					}
				} else if row.Hovered() {
					row.Background(k.hover)
				}
				if row.Clicked() {
					a.paletteOpen = false
					it.run()
				}
				row.Children(func() {
					ui.Icon(c, icon(it.glyph)).Size(15, 15).TextColor(k.textMuted)
					ui.Text(c, it.title).FontSize(13.5).FontWeight(500).TextColor(k.text).SingleLine().Ellipsis("…").Shrink(0.3).MinWidth(0)
					if it.detail != "" {
						ui.Text(c, it.detail).FontSize(13).TextColor(k.textFaint).SingleLine().Ellipsis("…").Shrink(1).MinWidth(0)
					}
					ui.Spacer(c)
					if it.state != "" {
						ui.Text(c, it.state).FontSize(12).TextColor(k.textFaint).Shrink(0)
					}
					if it.keys != "" {
						ui.Text(c, it.keys).FontSize(12).TextColor(k.textFaint).Padding(2, 7).Radius(6).Background(k.hover).Shrink(0)
					}
					if it.more {
						ui.Text(c, "›").FontSize(15).TextColor(k.textFaint).Shrink(0)
					}
				})
			}
		})
		if a.paletteFor == paletteActions && len(items) > 0 {
			a.paletteFooter(c, k, items[a.paletteSel])
		}
	})
	if was && !a.paletteOpen {
		a.cancelPrompt() // closed without an answer
		if t := a.tab(); t != nil && a.focusReq == nil && a.recording == nil {
			a.focusReq = t.Focus
		}
	}
}
