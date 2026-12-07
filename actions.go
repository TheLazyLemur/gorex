package main

import (
	"encoding/json"
	"fmt"
	"log"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"gorex/internal/rex"
)

// action is one of Rex's app actions that GoRex has, by Rex's name, title
// and group. Menus, the palette, keys and client.perform all run it.
// docs/specs/rex-parity/mac-actions.txt lists Rex's, and those GoRex has
// not yet.
type action struct {
	name, title, group string
	// args is a JSON Schema of the arguments it takes, with Rex's types,
	// nil when it takes none.
	args    map[string]any
	repeats bool
	// bare runs from menus and the palette without the arguments it
	// requires otherwise, asking for them or taking a default.
	bare bool
	// when, if set, is when it runs: its keys are its own then, before
	// any other binding's, and another's otherwise (Find's, while the find
	// bar is open; ⇧⌘G being Go to Directory's while it is not, as in Rex).
	when func(a *App) bool
	run  func(a *App, args map[string]any)
	// answer, if set, is what client.perform runs in run's place: on the
	// main thread, calling done once the action is over, with its failure.
	answer func(a *App, args map[string]any, done func(error))
}

// argsOf is a JSON Schema of an object of properties, those named in
// required required.
func argsOf(props map[string]any, required ...string) map[string]any {
	return map[string]any{"type": "object", "properties": props, "required": required}
}

// directions are where a pane goes.
var directions = map[string]any{"type": "string", "enum": []string{"left", "right", "up", "down"}}

// tabDirections are where a tab moves.
var tabDirections = map[string]any{"type": "string", "enum": []string{"backward", "forward"}}

// splitDirections are where a split puts the new pane, auto choosing for
// the pane's shape.
var splitDirections = map[string]any{"type": "string", "enum": []string{"left", "right", "up", "down", "auto"}}

// copyMotions are where pane.copy_mode.move takes copy mode's cursor.
var copyMotions = map[string]any{"type": "string", "enum": []string{"left", "right", "up", "down", "word_forward", "word_backward", "word_end",
	"big_word_forward", "big_word_backward", "big_word_end", "line_start", "line_first_non_blank", "line_end", "screen_top", "screen_middle",
	"screen_bottom", "half_page_up", "half_page_down", "page_up", "page_down", "scroll_up", "scroll_down", "history_top", "history_bottom",
	"paragraph_backward", "paragraph_forward"}}

// searchDirections are which way copy mode searches, againDirections
// which way it repeats one.
var (
	searchDirections = map[string]any{"type": "string", "enum": []string{"forward", "backward"}}
	againDirections  = map[string]any{"type": "string", "enum": []string{"same", "opposite"}}
)

// actions are in the order of Rex's list, so its groups follow one
// another as Rex's palette shows them. They are made in init, as some
// open windows, which load the keymap, which lists them.
var actions []*action

// actionsByName finds an action by its name, the first of that name: a
// key label asks once a binding, on every frame.
var actionsByName = map[string]*action{}

func init() {
	actions = actionList()
	for _, act := range actions {
		if actionsByName[act.name] == nil {
			actionsByName[act.name] = act
		}
	}
}

func actionList() []*action {
	return append([]*action{
		{name: "client.window.new", title: "New Window", group: "Window", run: func(a *App, _ map[string]any) { a.newAppWindow() }},
		{name: "client.window.close", title: "Close Window", group: "Window", run: func(a *App, _ map[string]any) { a.closeWindowNow() }},
		{name: "client.window.fullscreen.toggle", title: "Toggle Full Screen", group: "Window", run: func(a *App, _ map[string]any) { a.toggleFullScreen() }},
		{name: "client.close", title: "Close", group: "Window", run: func(a *App, _ map[string]any) { a.closeAny() }},
		{name: "client.palette.toggle", title: "Command Palette…", group: "App", run: func(a *App, _ map[string]any) { a.togglePalette(paletteActions) }},
		{name: "client.settings", title: "Settings…", group: "App", run: func(a *App, _ map[string]any) { a.showSettings() }},
		{name: "client.diagnostics", title: "Rex Diagnostics", group: "App", run: func(a *App, _ map[string]any) { a.showDiagnostics() }},
		{name: "client.onboarding", title: "Open Onboarding Session…", group: "App", run: func(a *App, _ map[string]any) { a.openOnboarding() }},
		{name: "client.visibility.toggle", title: "Toggle Visibility", group: "App", run: func(a *App, _ map[string]any) { a.toggleVisibility() }},
		{name: "client.quick_terminal.toggle", title: "Toggle Quick Terminal", group: "App", run: func(a *App, _ map[string]any) { a.toggleQuickTerminal() }},
		{name: "client.version.copy", title: "Copy Version Info", group: "App", run: func(a *App, _ map[string]any) { a.copyVersionInfo() }},
		{name: "client.debug.copy", title: "Copy Debug Info", group: "App", run: func(a *App, _ map[string]any) { a.copyDebugInfo() }},
		{name: "client.notice.dismiss", title: "Dismiss Notice", group: "App", run: func(a *App, _ map[string]any) { a.dismissNotice() }},
		{name: "client.shortcuts.edit", title: "Change Shortcut…", group: "App", run: func(a *App, _ map[string]any) { a.editShortcut() }},
		{name: "client.agents.setup", title: "Install Rex for Agents", group: "App", run: func(a *App, _ map[string]any) { a.installForAgents() }},
		{name: "client.server.restart", title: "Restart Server…", group: "App", run: func(a *App, _ map[string]any) { a.askRestartServer() }},
		{name: "client.url.open", title: "Open URL", group: "App", args: argsOf(map[string]any{"url": map[string]any{"type": "string"}}, "url"), run: func(a *App, args map[string]any) { a.openURL(args, ignore) }, answer: (*App).openURL},
		{name: "session.new", title: "New Session", group: "Session", run: func(a *App, _ map[string]any) { a.newSession() }},
		{name: "session.new.on_host", title: "New Session on Host…", group: "Session", run: func(a *App, _ map[string]any) { a.togglePalette(paletteNewOnHost) }},
		{name: "session.switch", title: "Change Session…", group: "Session", run: func(a *App, _ map[string]any) { a.openList(paletteSessions, switchSessions) }},
		// Go to Session takes session_id and, to show one of its tabs,
		// window_id, as Rex's app does.
		{name: "session.select", title: "Go to Session", group: "Session", args: argsOf(map[string]any{"session_id": map[string]any{"type": "string"}, "window_id": map[string]any{"type": "string"}}, "session_id"), run: func(a *App, args map[string]any) { a.selectSession(args) }},
		{name: "session.next", title: "Next Session", group: "Session", repeats: true, run: func(a *App, _ map[string]any) { a.stepSession(1) }},
		{name: "session.previous", title: "Previous Session", group: "Session", repeats: true, run: func(a *App, _ map[string]any) { a.stepSession(-1) }},
		{name: "session.rename", title: "Rename Session", group: "Session", run: func(a *App, _ map[string]any) { a.togglePalette(paletteRename) }},
		{name: "session.close", title: "Close Session", group: "Session", run: func(a *App, _ map[string]any) { a.closeSession() }},
		{name: "session.undo_close", title: "Undo Close", group: "Session", run: func(a *App, _ map[string]any) { a.undoClose() }},
		{name: "session.refresh", title: "Refresh Sessions", group: "Session", run: func(a *App, _ map[string]any) {
			for _, h := range a.conns {
				if h.client != nil {
					go a.refreshSessions(h)
				}
			}
		}},
		// The three fold the window's session in the sidebar, or the others,
		// as its row's menu does: Rex's arguments are unpublished.
		{name: "session.collapse", title: "Collapse Session", group: "Session", run: func(a *App, _ map[string]any) { a.setCollapsed(a.session, true) }},
		{name: "session.expand", title: "Expand Session", group: "Session", run: func(a *App, _ map[string]any) { a.setCollapsed(a.session, false) }},
		{name: "session.collapse_others", title: "Collapse Other Sessions", group: "Session", run: func(a *App, _ map[string]any) { a.collapseOthers(a.session) }},
		{name: "client.host.switch", title: "Switch Host", group: "Host", run: func(a *App, _ map[string]any) { a.togglePalette(paletteHosts) }},
		{name: "client.host.add", title: "Add Remote Host…", group: "Host", run: func(a *App, _ map[string]any) { a.togglePalette(paletteAddHost) }},
		{name: "client.host.remove", title: "Remove Host…", group: "Host", run: func(a *App, _ map[string]any) { a.togglePalette(paletteRemoveHost) }},
		{name: "client.host.disconnect", title: "Disconnect Host…", group: "Host", run: func(a *App, _ map[string]any) { a.togglePalette(paletteDisconnectHost) }},
		{name: "client.host.connect", title: "Connect Host…", group: "Host", run: func(a *App, _ map[string]any) { a.togglePalette(paletteConnectHost) }},
		{name: "client.host.forward_port", title: "Forward Port…", group: "Host", run: func(a *App, _ map[string]any) { a.togglePalette(paletteForward) }},
		{name: "client.tab.new", title: "New Tab", group: "Tab", run: func(a *App, _ map[string]any) { a.newTab(a.currentDir()) }},
		{name: "client.tab.close", title: "Close Tab", group: "Tab", run: func(a *App, _ map[string]any) { a.closeActiveTab() }},
		{name: "client.tab.close_others", title: "Close Other Tabs", group: "Tab", run: func(a *App, _ map[string]any) { a.closeOtherTabs(a.tab()) }},
		{name: "client.tab.rename", title: "Rename Tab", group: "Tab", run: func(a *App, _ map[string]any) { a.startRename() }},
		{name: "client.tab.next", title: "Show Next Tab", group: "Tab", repeats: true, run: func(a *App, _ map[string]any) { a.cycleTab(1) }},
		{name: "client.tab.previous", title: "Show Previous Tab", group: "Tab", repeats: true, run: func(a *App, _ map[string]any) { a.cycleTab(-1) }},
		{name: "client.tab.goto", title: "Go to Tab", group: "Tab", args: argsOf(map[string]any{"index": map[string]any{"type": "integer"}}, "index"), run: func(a *App, args map[string]any) { a.gotoTab(args) }},
		{name: "client.tab.move", title: "Move Tab", group: "Tab", args: argsOf(map[string]any{"direction": tabDirections}, "direction"), repeats: true, run: func(a *App, args map[string]any) { a.moveTabTo(args) }},
		{name: "client.tab.move.backward", title: "Move Tab Backward", group: "Tab", repeats: true, run: func(a *App, _ map[string]any) { a.moveTabBy(-1) }},
		{name: "client.tab.move.forward", title: "Move Tab Forward", group: "Tab", repeats: true, run: func(a *App, _ map[string]any) { a.moveTabBy(1) }},
		{name: "client.tab.move_to_new_window", title: "Move Tab to New Window", group: "Tab", run: func(a *App, _ map[string]any) { a.moveTabToNewWindow() }},
		{name: "client.tab.move_to_previous_session", title: "Move Tab to Previous Session", group: "Tab", run: func(a *App, _ map[string]any) { a.moveTabToSession(-1) }},
		{name: "client.tab.move_to_next_session", title: "Move Tab to Next Session", group: "Tab", run: func(a *App, _ map[string]any) { a.moveTabToSession(1) }},
		{name: "client.tab.mute", title: "Mute Tab", group: "Tab", args: argsOf(map[string]any{"window_id": map[string]any{"type": "string"}, "muted": map[string]any{"type": "boolean"}}), run: func(a *App, args map[string]any) { a.muteTab(args) }},
		{name: "client.tab.unread", title: "Mark as Unread", group: "Tab", args: argsOf(map[string]any{"window_id": map[string]any{"type": "string"}, "block_id": map[string]any{"type": "string"}, "unread": map[string]any{"type": "boolean"}}), run: func(a *App, args map[string]any) { a.markUnread(args) }},
		{name: "pane.split", title: "Split Pane", group: "Pane", args: argsOf(map[string]any{"direction": splitDirections}), run: func(a *App, args map[string]any) { a.splitPane(args) }},
		{name: "pane.split.left", title: "Split Pane Left", group: "Pane", run: func(a *App, _ map[string]any) { a.splitAt(false, true) }},
		{name: "pane.split.right", title: "Split Pane Right", group: "Pane", run: func(a *App, _ map[string]any) { a.split(false) }},
		{name: "pane.split.up", title: "Split Pane Up", group: "Pane", run: func(a *App, _ map[string]any) { a.splitAt(true, true) }},
		{name: "pane.split.down", title: "Split Pane Down", group: "Pane", run: func(a *App, _ map[string]any) { a.split(true) }},
		{name: "pane.split.auto", title: "Split Pane Best Fit", group: "Pane", run: func(a *App, _ map[string]any) { a.splitAuto() }},
		{name: "pane.focus", title: "Focus Pane", group: "Pane", args: argsOf(map[string]any{"direction": directions, "wrap": map[string]any{"type": "boolean"}}, "direction"), repeats: true, run: func(a *App, args map[string]any) { a.focusPane(args) }},
		{name: "pane.focus.left", title: "Focus Pane Left", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.focusPane(map[string]any{"direction": "left"}) }},
		{name: "pane.focus.right", title: "Focus Pane Right", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.focusPane(map[string]any{"direction": "right"}) }},
		{name: "pane.focus.up", title: "Focus Pane Up", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.focusPane(map[string]any{"direction": "up"}) }},
		{name: "pane.focus.down", title: "Focus Pane Down", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.focusPane(map[string]any{"direction": "down"}) }},
		{name: "pane.focus_next", title: "Focus Next Pane", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.focusNext("session.focus_next_pane", map[string]any{}) }},
		{name: "pane.focus_previous", title: "Focus Previous Pane", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.focusNext("session.focus_previous_pane", map[string]any{}) }},
		{name: "client.navigate.back", title: "Navigate Back", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.navigate(true) }},
		{name: "client.navigate.forward", title: "Navigate Forward", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.navigate(false) }},
		{name: "pane.move", title: "Move Pane", group: "Pane", args: argsOf(map[string]any{"direction": directions}, "direction"), repeats: true, run: func(a *App, args map[string]any) { a.movePane(args) }},
		{name: "pane.move.left", title: "Move Pane Left", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.movePane(map[string]any{"direction": "left"}) }},
		{name: "pane.move.right", title: "Move Pane Right", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.movePane(map[string]any{"direction": "right"}) }},
		{name: "pane.move.up", title: "Move Pane Up", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.movePane(map[string]any{"direction": "up"}) }},
		{name: "pane.move.down", title: "Move Pane Down", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.movePane(map[string]any{"direction": "down"}) }},
		{name: "pane.float", title: "Float Pane", group: "Pane", run: func(a *App, _ map[string]any) { a.floatPane() }},
		{name: "pane.new_floating", title: "New Floating Pane", group: "Pane", run: func(a *App, _ map[string]any) { a.newFloating() }},
		{name: "pane.minimize_floating", title: "Minimize Floating Window", group: "Pane", run: func(a *App, _ map[string]any) { a.minimizeFloating() }},
		{name: "pane.minimize_all_floating", title: "Minimize All Floating Windows", group: "Pane", run: func(a *App, _ map[string]any) { a.minimizeAllFloating() }},
		{name: "pane.zoom", title: "Zoom Pane", group: "Pane", run: func(a *App, _ map[string]any) { a.toggleZoom() }},
		{name: "pane.close", title: "Close Pane", group: "Pane", run: func(a *App, _ map[string]any) { a.closeFocused() }},
		{name: "pane.close_others", title: "Close Other Panes", group: "Pane", run: func(a *App, _ map[string]any) { a.closeOtherPanes() }},
		{name: "pane.balance", title: "Balance Splits", group: "Pane", run: func(a *App, _ map[string]any) { a.equalize() }},
		{name: "pane.resize", title: "Resize Pane", group: "Pane", args: argsOf(map[string]any{"direction": directions, "amount": map[string]any{"type": "number", "exclusiveMinimum": 0}}, "direction"), repeats: true, run: func(a *App, args map[string]any) { a.resizePane(args) }},
		{name: "pane.move_to_new_tab", title: "Move Pane to New Tab", group: "Pane", run: func(a *App, _ map[string]any) { a.movePaneToNewTab() }},
		{name: "pane.move_to_tab", title: "Move Pane to Tab…", group: "Pane", run: func(a *App, _ map[string]any) { a.togglePalette(paletteTabs) }},
		{name: "pane.go_to_directory", title: "Go to Directory…", group: "Pane", run: func(a *App, _ map[string]any) { a.togglePalette(paletteDirectory) }},
		{name: "pane.go_to", title: "Go to Anything…", group: "Pane", run: func(a *App, _ map[string]any) { a.openList(paletteGoTo, switchBlocks) }},
		{name: "pane.view_activity", title: "View Activity…", group: "Pane", run: func(a *App, _ map[string]any) { a.openList(paletteActivity, switchActivity) }},
		{name: "pane.insert_path", title: "Insert Path…", group: "Pane", run: func(a *App, _ map[string]any) { a.togglePalette(paletteInsertPath) }},
		{name: "pane.insert_file", title: "Insert File…", group: "Pane", run: func(a *App, _ map[string]any) { a.insertFile() }},
		{name: "pane.copy_id", title: "Copy Block ID", group: "Pane", run: func(a *App, _ map[string]any) { a.copyPaneID() }},
		{name: "pane.rename", title: "Rename Pane", group: "Pane", run: func(a *App, _ map[string]any) { a.togglePalette(paletteRenamePane) }},
		{name: "pane.paste", title: "Paste into Pane", group: "Pane", run: func(a *App, _ map[string]any) { a.pastePane() }},
		{name: "pane.copy", title: "Copy from Pane", group: "Pane", run: func(a *App, _ map[string]any) { a.paneCommand("copy") }},
		{name: "pane.select_all", title: "Select All in Pane", group: "Pane", run: func(a *App, _ map[string]any) { a.paneCommand("selectAll") }},
		{name: "pane.copy_mode.enter", title: "Enter Copy Mode", group: "Pane", run: func(a *App, _ map[string]any) { a.enterCopyMode() }},
		{name: "pane.copy_mode.exit", title: "Exit Copy Mode", group: "Pane", run: func(a *App, _ map[string]any) { a.exitCopyMode() }},
		{name: "pane.copy_mode.move", title: "Move Copy Mode Cursor", group: "Pane", args: argsOf(map[string]any{"to": copyMotions, "count": map[string]any{"type": "integer"}, "select": map[string]any{"type": "boolean"}}, "to"), repeats: true, run: func(a *App, args map[string]any) { a.copyMove(args) }},
		{name: "pane.copy_mode.select", title: "Select in Copy Mode", group: "Pane", args: argsOf(map[string]any{"mode": map[string]any{"type": "string", "enum": []string{"char", "line", "block"}}}, "mode"), run: func(a *App, args map[string]any) { a.copySelect(args) }},
		{name: "pane.copy_mode.swap_ends", title: "Swap Copy Mode Selection Ends", group: "Pane", run: func(a *App, _ map[string]any) { a.copySwapEnds() }},
		{name: "pane.copy_mode.yank", title: "Yank Copy Mode Selection", group: "Pane", run: func(a *App, _ map[string]any) { a.copyYank(false) }},
		{name: "pane.copy_mode.copy_to_line_end", title: "Yank to End of Line in Copy Mode", group: "Pane", run: func(a *App, _ map[string]any) { a.copyYank(true) }},
		{name: "pane.copy_mode.search", title: "Search in Copy Mode", group: "Pane", args: argsOf(map[string]any{"direction": searchDirections}, "direction"), run: func(a *App, args map[string]any) { a.copySearch(args) }},
		{name: "pane.copy_mode.search_again", title: "Repeat Copy Mode Search", group: "Pane", args: argsOf(map[string]any{"direction": againDirections}, "direction"), repeats: true, run: func(a *App, args map[string]any) { a.copySearchAgain(args) }},
		{name: "pane.copy_mode.find", title: "Find Character in Copy Mode", group: "Pane", args: argsOf(map[string]any{"direction": searchDirections, "till": map[string]any{"type": "boolean"}}, "direction"), run: func(a *App, args map[string]any) { a.copyFind(args) }},
		{name: "pane.copy_mode.find_again", title: "Repeat Copy Mode Character Find", group: "Pane", args: argsOf(map[string]any{"direction": againDirections}, "direction"), repeats: true, run: func(a *App, args map[string]any) { a.copyFindAgain(args) }},
		{name: "pane.copy_mode.count", title: "Type Copy Mode Count", group: "Pane", args: argsOf(map[string]any{"digit": map[string]any{"type": "integer", "minimum": 0, "maximum": 9}}, "digit"), run: func(a *App, args map[string]any) { a.copyCount(args) }},
		{name: "pane.send_key", title: "Send Key", group: "Pane", args: argsOf(map[string]any{"key": map[string]any{"type": "string"}}, "key"), run: func(a *App, args map[string]any) { a.sendKey(args) }},
		{name: "client.prompt.previous", title: "Jump to Previous Prompt", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.jumpPrompt(-1) }},
		{name: "client.prompt.next", title: "Jump to Next Prompt", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.jumpPrompt(1) }},
		{name: "client.scroll.page_up", title: "Scroll Page Up", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.scrollPagesBy(-1) }},
		{name: "client.scroll.page_down", title: "Scroll Page Down", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.scrollPagesBy(1) }},
		{name: "client.scroll.lines", title: "Scroll by Lines", group: "Pane", args: argsOf(map[string]any{"count": map[string]any{"type": "integer"}}, "count"), repeats: true, run: func(a *App, args map[string]any) { a.scrollLines(args) }},
		{name: "client.scroll.pages", title: "Scroll by Pages", group: "Pane", args: argsOf(map[string]any{"count": map[string]any{"type": "number"}}, "count"), repeats: true, run: func(a *App, args map[string]any) { a.scrollPages(args) }},
		{name: "client.scroll.top", title: "Scroll to Top", group: "Pane", run: func(a *App, _ map[string]any) { a.scrollEnd(true) }},
		{name: "client.scroll.bottom", title: "Scroll to Bottom", group: "Pane", run: func(a *App, _ map[string]any) { a.scrollEnd(false) }},
		{name: "client.quick_look", title: "Quick Look", group: "Pane", run: func(a *App, _ map[string]any) { a.quickLookPane() }},
		{name: "client.mode.enter", title: "Enter Mode", group: "Keys", args: argsOf(map[string]any{"name": map[string]any{"type": "string"}, "once": map[string]any{"type": "boolean"}}, "name"), run: func(a *App, args map[string]any) { a.enterMode(args) }},
		{name: "client.mode.exit", title: "Exit Mode", group: "Keys", run: func(a *App, _ map[string]any) { a.exitMode(false) }},
		{name: "client.mode.exit_all", title: "Exit All Modes", group: "Keys", run: func(a *App, _ map[string]any) { a.exitMode(true) }},
		// Bound inside a sequence, press shows its hints; elsewhere it has
		// no sequence to list.
		{name: "client.key_hints.show", title: "Show Key Hints", group: "Keys", run: func(*App, map[string]any) {}},
		{name: "client.find.open", title: "Find…", group: "Find", run: func(a *App, _ map[string]any) { a.openFind() }},
		{name: "client.find.next", title: "Find Next", group: "Find", repeats: true, when: (*App).findOpen, run: func(a *App, _ map[string]any) { a.findStep(1) }},
		{name: "client.find.previous", title: "Find Previous", group: "Find", repeats: true, when: (*App).findOpen, run: func(a *App, _ map[string]any) { a.findStep(-1) }},
		{name: "client.font.increase", title: "Increase Font Size", group: "View", repeats: true, run: func(a *App, _ map[string]any) { a.sizeFont(1) }},
		{name: "client.font.decrease", title: "Decrease Font Size", group: "View", repeats: true, run: func(a *App, _ map[string]any) { a.sizeFont(-1) }},
		{name: "client.font.reset", title: "Reset Font Size", group: "View", run: func(a *App, _ map[string]any) { a.sizeFont(0) }},
		{name: "client.sidebar.toggle", title: "Toggle Sidebar", group: "View", run: func(a *App, _ map[string]any) { a.toggleSidebar() }},
		{name: "client.sidebar.activity.toggle", title: "Toggle Activity", group: "View", run: func(a *App, _ map[string]any) { a.toggleActivity() }},
		{name: "client.sidebar.activity.by_session", title: "Show Activity by Session", group: "View", run: func(a *App, _ map[string]any) { a.showActivity(true) }},
		{name: "client.sidebar.activity.by_priority", title: "Show Activity by Priority", group: "View", run: func(a *App, _ map[string]any) { a.showActivity(false) }},
		{name: "client.sidebar.filter.focus", title: "Focus Tab Filter", group: "View", run: func(a *App, _ map[string]any) { a.focusFilter() }},
		{name: "client.tab_style.toggle", title: "Toggle Toolbar Layout", group: "View", run: func(a *App, _ map[string]any) { a.toggleTabStyle() }},
		{name: "client.toolbar.reveal", title: "Reveal Toolbar", group: "View", run: func(a *App, _ map[string]any) { a.revealToolbar() }},
		{name: "client.pane_header.reveal", title: "Reveal Pane Header", group: "View", run: func(a *App, _ map[string]any) { a.revealPaneHeader() }},
		{name: "client.theme.change", title: "Change Theme…", group: "View", args: argsOf(map[string]any{"name": map[string]any{"type": "string"}}), run: func(a *App, args map[string]any) { a.changeTheme(args) }},
		{name: "client.theme.import", title: "Import Theme File", group: "View", args: argsOf(map[string]any{"path": map[string]any{"type": "string"}}, "path"), bare: true, run: func(a *App, args map[string]any) { a.importThemeAction(args) }},
		{name: "client.appearance.switch_mode", title: "Switch Appearance Mode", group: "View", args: argsOf(map[string]any{"mode": map[string]any{"type": "string", "enum": []string{"light", "dark", "toggle"}}}, "mode"), bare: true, run: func(a *App, args map[string]any) { a.switchMode(args) }},
		{name: "client.config.copy_path", title: "Copy Config File Path", group: "View", run: func(a *App, _ map[string]any) { a.copyConfigPath() }},
		{name: "client.config.reload", title: "Reload Config", group: "View", run: func(a *App, _ map[string]any) { a.reloadConfig() }},
	}, settingActions()...)
}

// actionNamed is the action of that name, nil when GoRex lacks it.
func actionNamed(name string) *action { return actionsByName[name] }

// binding is a default key of an action: Rex's on macOS, and GoRex's
// elsewhere, both spelt as Rex spells keys. Elsewhere Control and a letter
// are the terminal's, so ⌘ becomes Ctrl+Shift, as when copying and
// pasting; Alt and Control-Alt make characters (AltGr), and Alt and a
// letter open the menus on Windows.
type binding struct {
	mac, other, action string
	args               map[string]any
	// mode is the mode the key is in, "" for none.
	mode string
}

// bindings are in the order of Rex's list. A key two actions have is the
// first one's, but while an action that runs only at times runs
// (action.when).
var bindings = slices.Concat([]binding{
	{mac: "shift+cmd+n", action: "client.window.new"},
	{mac: "shift+cmd+w", action: "client.window.close"},
	{mac: "ctrl+cmd+f", other: "f11", action: "client.window.fullscreen.toggle"},
	{mac: "cmd+w", other: "ctrl+shift+w", action: "client.close"},
	{mac: "shift+cmd+p", other: "ctrl+shift+p", action: "client.palette.toggle"},
	{mac: "cmd+,", other: "ctrl+,", action: "client.settings"},
	{mac: "shift+cmd+,", action: "client.diagnostics"},
	{mac: "shift+cmd+.", other: "ctrl+shift+.", action: "client.notice.dismiss"},
	{mac: "cmd+n", other: "ctrl+shift+n", action: "session.new"},
	{mac: "alt+cmd+n", action: "session.new.on_host"},
	{mac: "cmd+k", other: "ctrl+shift+k", action: "session.switch"},
	{mac: "shift+cmd+t", action: "session.undo_close"},
	{mac: "cmd+r", action: "session.refresh"},
	{mac: "cmd+t", other: "ctrl+shift+t", action: "client.tab.new"},
	{mac: "alt+cmd+w", action: "client.tab.close"},
	{mac: "ctrl+tab", other: "ctrl+tab", action: "client.tab.next"},
	{mac: "shift+cmd+]", other: "ctrl+pagedown", action: "client.tab.next"},
	{mac: "ctrl+shift+tab", other: "ctrl+shift+tab", action: "client.tab.previous"},
	{mac: "shift+cmd+[", other: "ctrl+pageup", action: "client.tab.previous"},
}, tabKeys(), []binding{
	{mac: "ctrl+shift+up", action: "client.tab.move.backward"},
	{mac: "ctrl+shift+down", action: "client.tab.move.forward"},
	{mac: "alt+cmd+u", action: "client.tab.unread"},
	{mac: "shift+cmd+left", action: "pane.split.left"},
	{mac: "cmd+d", other: "ctrl+shift+d", action: "pane.split.right"},
	{mac: "shift+cmd+right", action: "pane.split.right"},
	{mac: "shift+cmd+up", action: "pane.split.up"},
	{mac: "shift+cmd+d", other: "ctrl+shift+e", action: "pane.split.down"},
	{mac: "shift+cmd+down", action: "pane.split.down"},
	{mac: "cmd+enter", action: "pane.split.auto"},
	{mac: "alt+cmd+left", other: "alt+left", action: "pane.focus.left"},
	{mac: "alt+cmd+right", other: "alt+right", action: "pane.focus.right"},
	{mac: "alt+cmd+up", other: "alt+up", action: "pane.focus.up"},
	{mac: "alt+cmd+down", other: "alt+down", action: "pane.focus.down"},
	{mac: "cmd+]", other: "ctrl+shift+]", action: "pane.focus_next"},
	{mac: "cmd+[", other: "ctrl+shift+[", action: "pane.focus_previous"},
	{mac: "alt+cmd+[", action: "client.navigate.back"},
	{mac: "alt+cmd+]", action: "client.navigate.forward"},
	{mac: "alt+shift+cmd+left", action: "pane.move.left"},
	{mac: "alt+shift+cmd+right", action: "pane.move.right"},
	{mac: "alt+shift+cmd+up", action: "pane.move.up"},
	{mac: "alt+shift+cmd+down", action: "pane.move.down"},
	{mac: "alt+cmd+enter", action: "pane.float"},
	{mac: "alt+cmd+m", action: "pane.minimize_floating"},
	{mac: "alt+shift+cmd+enter", action: "pane.minimize_all_floating"},
	{mac: "shift+cmd+enter", other: "ctrl+shift+enter", action: "pane.zoom"},
	{mac: "cmd+w", action: "pane.close"},
	{mac: "shift+cmd+g", other: "ctrl+shift+g", action: "pane.go_to_directory"},
	{mac: "cmd+p", action: "pane.go_to"},
	{mac: "ctrl+cmd+i", action: "pane.insert_path"},
	{mac: "shift+cmd+c", action: "pane.copy_mode.enter"},
}, copyKeys(), []binding{
	{mac: "cmd+backspace", action: "pane.send_key", args: map[string]any{"key": "ctrl+u"}},
	{mac: "cmd+left", action: "pane.send_key", args: map[string]any{"key": "ctrl+a"}},
	{mac: "cmd+right", action: "pane.send_key", args: map[string]any{"key": "ctrl+e"}},
	{mac: "alt+left", action: "pane.send_key", args: map[string]any{"key": "alt+b"}},
	{mac: "alt+right", action: "pane.send_key", args: map[string]any{"key": "alt+f"}},
	{mac: "cmd+up", action: "client.prompt.previous"},
	{mac: "cmd+down", action: "client.prompt.next"},
	{mac: "cmd+pageup", action: "client.scroll.page_up"},
	{mac: "cmd+pagedown", action: "client.scroll.page_down"},
	{mac: "cmd+home", action: "client.scroll.top"},
	{mac: "cmd+end", action: "client.scroll.bottom"},
	{mac: "cmd+f", other: "ctrl+shift+f", action: "client.find.open"},
	{mac: "cmd+g", action: "client.find.next"},
	{mac: "shift+cmd+g", action: "client.find.previous"},
	{mac: "cmd+y", action: "client.quick_look"},
	{mac: "shift+cmd+=", action: "client.font.increase"},
	{mac: "cmd+=", other: "ctrl+=", action: "client.font.increase"},
	{mac: "cmd+-", other: "ctrl+-", action: "client.font.decrease"},
	{mac: "cmd+[Digit0]", other: "ctrl+0", action: "client.font.reset"},
	{mac: "cmd+/", action: "client.sidebar.toggle"},
	{mac: "shift+cmd+s", action: "client.tab_style.toggle"},
	{mac: "alt+cmd+t", action: "client.toolbar.reveal"},
	{mac: "alt+shift+cmd+t", action: "client.pane_header.reveal"},
	{mac: "cmd+.", action: "client.sidebar.activity.toggle"},
	{mac: "alt+cmd+f", action: "client.sidebar.filter.focus"},
})

// copyKeys are copy mode's, in its mode, as Rex's list gives them; the
// arguments each takes are Rex's binary's and vi's. Elsewhere they are the
// same, but those with ⌘.
func copyKeys() []binding {
	var out []binding
	add := func(action string, args map[string]any, keys ...string) {
		for _, k := range keys {
			other := k
			if strings.Contains(k, "cmd") {
				other = ""
			}
			out = append(out, binding{mac: k, other: other, action: action, args: args, mode: copyModeName})
		}
	}
	add("pane.copy_mode.exit", nil, "esc", "q")
	for _, m := range []struct{ keys, to string }{
		{"h left", "left"}, {"l right", "right"}, {"k up", "up"}, {"j down", "down"}, {"w", "word_forward"}, {"b", "word_backward"},
		{"e", "word_end"}, {"shift+w", "big_word_forward"}, {"shift+b", "big_word_backward"}, {"shift+e", "big_word_end"},
		{"0 home", "line_start"}, {"shift+6", "line_first_non_blank"}, {"shift+4 end", "line_end"}, {"shift+h", "screen_top"},
		{"shift+m", "screen_middle"}, {"shift+l", "screen_bottom"}, {"ctrl+u", "half_page_up"}, {"ctrl+d", "half_page_down"},
		{"ctrl+b pageup", "page_up"}, {"ctrl+f pagedown", "page_down"}, {"ctrl+y", "scroll_up"}, {"ctrl+e", "scroll_down"},
		{"g", "history_top"}, {"shift+g", "history_bottom"}, {"shift+[", "paragraph_backward"}, {"shift+]", "paragraph_forward"},
	} {
		add("pane.copy_mode.move", map[string]any{"to": m.to}, strings.Fields(m.keys)...)
	}
	// Shift with a motion extends a selection, as in Windows Terminal's mark mode.
	for _, m := range []struct{ keys, to string }{
		{"shift+left", "left"}, {"shift+right", "right"}, {"shift+up", "up"}, {"shift+down", "down"},
		{"alt+shift+left", "word_backward"}, {"alt+shift+right", "word_forward"}, {"shift+cmd+left", "line_start"},
		{"shift+cmd+right", "line_end"}, {"shift+home", "line_start"}, {"shift+end", "line_end"}, {"shift+pageup", "page_up"},
		{"shift+pagedown", "page_down"}, {"shift+cmd+up", "history_top"}, {"shift+cmd+down", "history_bottom"},
	} {
		add("pane.copy_mode.move", map[string]any{"to": m.to, "select": true}, m.keys)
	}
	add("pane.copy_mode.select", map[string]any{"mode": "char"}, "v")
	add("pane.copy_mode.select", map[string]any{"mode": "line"}, "shift+v")
	add("pane.copy_mode.select", map[string]any{"mode": "block"}, "ctrl+v")
	add("pane.copy_mode.swap_ends", nil, "o")
	add("pane.copy_mode.yank", nil, "y", "enter")
	add("pane.copy_mode.copy_to_line_end", nil, "shift+d")
	add("pane.copy_mode.search", map[string]any{"direction": "forward"}, "/")
	add("pane.copy_mode.search", map[string]any{"direction": "backward"}, "shift+/")
	add("pane.copy_mode.search_again", map[string]any{"direction": "same"}, "n")
	add("pane.copy_mode.search_again", map[string]any{"direction": "opposite"}, "shift+n")
	add("pane.copy_mode.find", map[string]any{"direction": "forward"}, "f")
	add("pane.copy_mode.find", map[string]any{"direction": "backward"}, "shift+f")
	add("pane.copy_mode.find", map[string]any{"direction": "forward", "till": true}, "t")
	add("pane.copy_mode.find", map[string]any{"direction": "backward", "till": true}, "shift+t")
	add("pane.copy_mode.find_again", map[string]any{"direction": "same"}, ";")
	add("pane.copy_mode.find_again", map[string]any{"direction": "opposite"}, ",")
	for d := range 10 {
		add("pane.copy_mode.count", map[string]any{"digit": d}, strconv.Itoa(d))
	}
	return out
}

// tabKeys are Go to Tab's: ⌘1 to ⌘9.
func tabKeys() []binding {
	var out []binding
	for i := 1; i <= 9; i++ {
		out = append(out, binding{mac: fmt.Sprintf("cmd+[Digit%d]", i), other: fmt.Sprintf("ctrl+shift+%d", i), action: "client.tab.goto", args: map[string]any{"index": i}})
	}
	return out
}

// key is the binding's key here, "" when it has none.
func (b binding) key() string {
	if runtime.GOOS == "darwin" {
		return b.mac
	}
	return b.other
}

// keysOf are the bindings of the action that have a key here.
func keysOf(name string) []binding {
	var out []binding
	for _, b := range bindings {
		if b.action == name && b.key() != "" {
			out = append(out, b)
		}
	}
	return out
}

// owns reports whether the binding is the first of its key, the one the
// key runs.
func (b binding) owns() bool {
	k := b.key()
	return k != "" && bindings[slices.IndexFunc(bindings, func(o binding) bool { return o.key() == k && o.mode == b.mode })].action == b.action
}

// accelerator is the key as a menu takes it: a key named by its place as
// the key a US layout has there, "" for a place the window has no key
// for.
func accelerator(key string) string {
	i := strings.LastIndexByte(key, '+') + 1
	if name := key[i:]; len(name) > 2 && name[0] == '[' {
		if n, ok := codeNames[strings.Trim(name, "[]")]; ok {
			return key[:i] + n
		}
		return ""
	}
	return key
}

// keyLabel is the key as the palette and tooltips show it: ⇧⌘D on macOS,
// Ctrl+Shift+D elsewhere.
func keyLabel(key string) string {
	// The modifiers, then the key, which may be the + key, or a place the
	// window has no key for, shown as written, as [BrowserBack].
	k := cmpOr(accelerator(key), key)
	var parts []string
	if i := strings.LastIndexByte(k[:len(k)-1], '+'); i >= 0 {
		parts, k = strings.Split(k[:i], "+"), k[i+1:]
	}
	parts = append(parts, k)
	name := k
	if runtime.GOOS != "darwin" {
		for i, p := range parts {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
		return strings.Join(parts, "+")
	}
	var b strings.Builder
	for _, m := range []struct{ name, glyph string }{{"ctrl", "⌃"}, {"alt", "⌥"}, {"shift", "⇧"}, {"cmd", "⌘"}} {
		if slices.Contains(parts[:len(parts)-1], m.name) {
			b.WriteString(m.glyph)
		}
	}
	if g, ok := map[string]string{"enter": "↩", "tab": "⇥", "left": "←", "right": "→", "up": "↑", "down": "↓", "-": "−"}[name]; ok {
		name = g
	}
	if !strings.HasPrefix(name, "[") {
		name = strings.ToUpper(name)
	}
	b.WriteString(name)
	return b.String()
}

// perform answers a client_perform_requested, on the client's goroutine:
// an action the app has runs on the main thread with the request's
// arguments, then the reply goes; the app refuses any other with
// not_supported, as Rex's app refuses an action it lacks.
func (a *App) perform(payload json.RawMessage) { a.performFor(a.hostConn, payload) }

// performFor performs what a host's server asks, answering it.
func (a *App) performFor(h *hostConn, payload json.RawMessage) {
	var req struct {
		CallID string         `json:"call_id"`
		Action string         `json:"action"`
		Args   map[string]any `json:"args"`
	}
	json.Unmarshal(payload, &req)
	reply := func(result map[string]any) {
		result["call_id"] = req.CallID
		if err := h.client.Call("client.reply", result, nil); err != nil {
			log.Printf("client.reply: %v", err)
		}
	}
	act := actionNamed(req.Action)
	if !on(prefs.RemoteControl) {
		// Rex's error code for it is unpublished.
		go reply(map[string]any{"error": map[string]any{"code": "refused", "message": "GoRex is not accepting actions. Turn on Remote Control in its Settings under General."}})
		return
	}
	if act == nil {
		go reply(map[string]any{"error": map[string]any{"code": "not_supported", "message": fmt.Sprintf("GoRex has no action %q", req.Action)}})
		return
	}
	a.update(func() {
		if act.answer == nil {
			act.run(a, req.Args)
			go reply(map[string]any{"result": nil})
			return
		}
		act.answer(a, req.Args, func(err error) {
			if err != nil {
				// Rex's app's code for an action's failure that has none of its own.
				go reply(map[string]any{"error": map[string]any{"code": rex.CodeInternal, "message": err.Error()}})
				return
			}
			go reply(map[string]any{"result": nil})
		})
	})
}
