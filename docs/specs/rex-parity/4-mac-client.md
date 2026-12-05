# Rex parity, phase 4: The Mac client

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** The rest of the Mac client: multiple sessions and windows, sidebar and Activity, floating panes, remaining pane and tab actions, find, prompts, Go to Anything, Quick Look; links and paths, dragging, files into terminals, workspace restore, close confirmation, macOS integration, hover cards, Kitty graphics, `rex.ui`, paste and typing conveniences; and the gaps Rex's changelog found in phases 1 and 3.

## User Stories

### Mac client (phase 4)

55. As a user, I want several sessions on one server, with New Session (`⌘N`), Change Session (`⌘K`), Go to Session, Next/Previous Session, Rename Session and Close Session, so that I can keep projects apart. Done so far: each app window shows one of the server's sessions, as Rex's app gives each window a selected session; the app is one client of the server however many windows it has, attached to each session it showed. `session.new` makes a session and shows it with a tab in home; `session.switch` lists the sessions in the palette; `session.select` takes `session_id` and, to show one of its tabs, `window_id`, as Rex's app does; `session.next` and `session.previous` go round `session.list`'s order; `session.rename` takes the name in the palette (`session.set_label`); `session.close` destroys the session so that it can be undone and shows the session after it, else before it, that no other window shows, else a new one. A window whose session another client destroys shows the first session no window shows, else a new one. No window shows which session it is until the sidebar (story 58).
56. As a user, I want several app windows (`⇧⌘N`, `⇧⌘W`, `⌃⌘F`), so that I can put sessions on different screens. Done so far: a session shows in one window at a time, as the server gives a client one stream of a block, and Rex's app names creating a session in a new window and moving a session to this window: `client.window.new` opens a window on a new session (Rex's own choice is unchecked, its app not being one to drive here); choosing a session another window shows brings that window to the front, and the palette says so; `client.window.close` and `client.window.fullscreen.toggle` act on their own window; menus and `client.perform` act on the focused window, else the one opened last; the last window to close takes the connection with it.
57. As a user, I want `⌘W` (`client.close`) to close the focused pane, else the selected tab, else the window, and `client.undo_close` to reopen what I closed last, so that it behaves as in Rex. Done so far: the server keeps what an undoable `block.close`, `session.close_window` or `session.destroy` takes away, and `client.undo_close` reopens it, checked against a throwaway Rex (1-server.md, story 12); the app closes panes, tabs and sessions so that they can be undone, and Undo Close (`session.undo_close`, `⇧⌘T`, the action's name in Rex's table) shows what came back.
58. As a user, I want a sidebar (`⌘/`) listing sessions and their tabs, with collapse and expand, a tab filter and Activity (`⌘.`) by session or by priority, so that I can see all my work at once. Done (unit 4.4): the app hears the whole server (`session.attach_all`, scope all), as Rex's app lists every session; the sidebar, shown by default (story 90's sidebar layout, unit 4.4c), lists each session in the server's order with its tabs, the window's own in bold, the selected tab raised; a session folds and unfolds from its row or its menu (Collapse Session, Expand Session, Collapse Other Sessions, New Tab), a folded one showing its tab count and the state that needs the user most; its row's button opens a tab in it and the header's a new session; a tab's row goes to it, in the window that shows its session, and its menu mutes it, marks it unread or read and closes it. The tab filter (Focus Tab Filter) keeps the tabs whose name, directory or session holds what is typed, Return opening the first and Escape clearing it. Toggle Activity shows, in place of the tabs, a row for each pane whose program reports its status, grouped by priority (Blocked, Failed, Done, Working, Idle; Rex's default) with its session named, or by session (Show Activity by Session, by Priority, or the Activity button's menu), each with its state, name, progress and message, opening its pane; "No processes are reporting activity" when none. While the sidebar is hidden its button shows a dot when a pane of a tab not muted is blocked, failed, done or unread; Toggle Activity shows the sidebar. With the sidebar showing, Show Next and Previous Tab go on into the next or previous session's tabs, as Rex's changelog says. Mute Tab (`window_id`, `muted`) and Mark as Unread (`window_id`, `block_id`, `unread`, `⌥⌘U`) as Rex's Mac Actions page gives their arguments, both left out toggling; they are the app's, kept in settings.json as Rex keeps them in its app, and showing a pane marks it read. Left: closing panes from Activity, drags (story 98), the Online Hosts filter (phase 6). Checked in a built scratch app.
59. As a user, I want tabs I can close (others too), rename, go to by number (`⌘1…9`), move backward and forward (`⌃⇧PageUp`/`PageDown`), move to a new window and move to another session (`session.transfer_window`), so that tab management matches Rex. Done so far: the server's `session.transfer_window`, checked against a throwaway Rex: the window leaves as if closed and arrives as if opened, its blocks' streams end with 4000 "block closed", and its blocks lose their owner without an event, the caller taking them when it is attached to the other session; `rex window move --to` and `--focus` (2-cli.md). Done: Close Other Tabs; Move Tab (`direction` backward or forward, as the user's init.lua binds it), Move Tab Backward and Forward (`⌃⇧↑`, `⌃⇧↓`, Rex's table's keys), stopping at the ends; Go to Tab's `index` of -1 is the last tab, as Rex's app describes it; Move Tab to New Window opens an app window on a new session with the tab, a window's only tab staying, as a session shows in one window at a time (4.1); Move Tab to Previous and Next Session go round `session.list`'s order, the tab becoming the other session's active one, and a window whose last tab left shows that session, or closes when another window shows it. Rename Tab and Go to Tab were done in phase 3. Checked in a built scratch app.
60. As a user, I want to split left, right, up, down and best fit (`⇧⌘←`, `⌘D`, `⇧⌘↑`, `⇧⌘D`, `⌘↩`), so that I can split any way. Done: Split Pane Left and Up put the new pane before the focused one; Best Fit splits along the pane's longer side, as Rex's app describes it, a pane wider than tall on the screen side by side. Checked in a built scratch app.
61. As a user, I want to move panes (`⌥⇧⌘`+arrows), swap them, move a pane to a new tab or another tab, close other panes, balance splits and resize, so that I can rearrange a layout. Done: Move Pane (`direction`) and its four arrows swap the focused pane with the one next to it on the screen, the focus going with it, which Rex's palette keywords (move, swap, rearrange) suggest, Rex having no swap action of its own (unchecked against Rex's app, which cannot be driven here); Move Pane to New Tab puts the pane, its program running on, in a tab after the selected one, a tab's only pane staying; Move Pane to Tab… lists the other tabs in the palette and puts the pane beside the chosen tab's focused pane; Close Other Panes; Resize Pane's `amount` is a percentage of the split, 5 when left out, as Rex's app describes it. Balance Splits was done in phase 3, and balances the focused pane's layer. Focus Pane (`pane.focus`) takes Rex's `wrap`, true when left out, going on from the tab's other edge when no pane is that way; it and its four arrows find floating panes too, by where they are on the screen. Checked in a built scratch app.
62. As a user, I want floating panes: float a pane (`⌥⌘↩`), a new floating pane, minimise one (`⌥⌘M`) or all (`⌥⇧⌘↩`), raise, lower and resize them, held by the server as layers on the window (`session.new_layer`, `close_layer`, `raise_layer`, `lower_layer`, `resize_layer`, `set_layer_state`, `float_block`), so that I can keep a terminal on top. Done: the server's seven layer methods, and every session method, the view, the focus, zooms, undo and restarts taking floating layers in, checked against a throwaway Rex (TestDifferential's floating layers scenarios; the brief had them as phase 1's, but phase 1 left them out); `rex.session` gains Rex's `set_layer_state`, `own_block` and `disown_block`, which the user's init.lua needs. The app draws a tab's floating layers at their bounds over its tiled panes, a floating zoom in front of all, and minimized ones as capsules at the tab's bottom right that show them again; a floating pane's header drag moves its layer and its corner sizes it, and clicking it raises it. Float Pane floats the focused pane, or puts a floating one back beside the last tiled pane (Rex's app's keywords: dock, undock); New Floating Pane; Minimize Floating Window minimizes the focused floating pane, or from a tiled pane shows the frontmost minimized one; Minimize All Floating Windows minimizes them all, or shows them all when none shows, as Rex's app describes them. Where a new floating pane goes is GoRex's own (centred, each one stepped), Rex's being unpublished. The user's init.lua actions new_pane, toggle_floating, cycle_floating, toggle_embed and zj_resize checked in a built scratch app.
63. As a user, I want Zoom Pane (`⇧⌘↩`), Rename Pane, Copy Pane ID, Paste into Pane, Copy from Pane, Select All in Pane and Send Key (`⌘⌫`), so that pane actions match Rex. Done: Rename Pane takes the name in the palette (`session.set_block_label`), which the pane's header and its tab show; Copy Block ID; Paste into Pane, bracketed when the program asks; Copy from Pane and Select All in Pane on macOS, as the Edit menu does (elsewhere they do nothing yet: mygo gives the app no way to send its terminal an edit command); Send Key takes Rex's `key`, written as a binding is, and Rex's defaults: `⌘⌫` ctrl+u, `⌘←` ctrl+a, `⌘→` ctrl+e, `⌥←` alt+b and `⌥→` alt+f, from Rex's binary. Zoom Pane was done in phase 3. Checked in a built scratch app.
64. As a user, I want Find (`⌘F`, `⌘G`, `⇧⌘G`) in a pane's scrollback, and Rex's copy mode (`pane.copy_mode.*`) to select and copy from it with the keyboard, so that I can search and take output. Done (unit 4.5): GoRex's fork of MyGo (`third_party/mygo`) gives the app the terminal's scrollback, search, selection and marks it draws. Find… opens a bar at the top right of the focused pane that searches its screen and scrollback as typed, with libghostty's search (ASCII letters in either case), marks every match and the chosen one, starting from the newest at or above the bottom of the view, and shows "k of n"; Find Next (`⌘G`, Return) goes to the match before, older, and Find Previous (`⇧⌘G`, Shift-Return) to the one after, going round and scrolling each into view; Escape closes it. Find Previous does nothing while no bar is open, `⇧⌘G` being Go to Directory then (story 66). Copy mode (`⇧⌘C`) starts at the terminal's cursor with a cursor of its own; its keys are Rex's defaults with Rex's arguments (`to`, `count`, `select`; `mode`; `direction`, `till`; `digit`), bound in a mode the app enters, `copy_mode`, so that they can be rebound as `copy_mode/<key>`: motions by character, vi word and WORD, line, screen, half page, page, a row of the view, the whole history and paragraph, counts typed before them (0 being a digit once one is typed), character, line and block selections, Shift with a motion extending a selection that a motion without it ends (story 106's), swapping its ends, yanking it or to the line's end, which leaves copy mode, `/` and `?` searching from the cursor in the find bar's field, `n` and `N`, `f`, `F`, `t`, `T`, `;` and `,`. Leaving it (Escape, `q`, or the pane losing the focus) scrolls the view back to where it was. Rex's name for the mode, its colours and the find bar's look are unpublished and GoRex's own; copy mode's search moves the cursor without marking the matches. Checked in a built scratch app with a copy of the user's init.lua: copy mode's motions, selections and search field and `q`, and the Find bar opened by its scroll mode's `f`; typing in the Find bar and yanking (which would write the user's clipboard) only in the app's tests.
65. As a user, I want Jump to Previous/Next Prompt (`⌘↑`/`⌘↓`) using OSC 133, so that I can move between commands. Done (unit 4.5): each scrolls the focused pane so that the prompt before or after the one at the top of the view, as OSC 133;A marks it, is at the top, Jump to Next Prompt going to the latest output after the last; the Scroll actions too (`client.scroll.lines` and `client.scroll.pages` with Rex's `count`, a page being the view's rows, Page Up and Down, Top and Bottom), which the user's init.lua binds in its scroll mode. Checked in a built scratch app with a copy of the user's init.lua: its scroll mode's `ctrl+f`, `k`, `u`, `d`, `down`, `pageup` and `ctrl+c`, and `⌘↑`, `⌘↓` over prompts a program marked.
66. As a user, I want Go to Anything (`⌘P`), Go to Directory (`⇧⌘G`), Insert Path (`⌃⌘I`) and View Activity, so that I can navigate quickly. Done (unit 4.6): Go to Anything lists every session of the server, under it its tabs and the panes of a tab that has several, as Rex's lists sessions, tabs and panes, and goes to the one chosen, in the window that shows its session; View Activity… lists the panes whose programs report their status, by priority as Activity does, and goes to the one chosen; Go to Directory… lists the folder typed, from the focused pane's, and its folders, Tab completing, and opens a tab in the one chosen, ⌥↩ copying its path instead, as Rex's changelog says; Insert Path… lists the recent paths, then the files and folders of the folder typed, and types the one chosen at the focused pane's cursor, quoted for the shell, ⌘⌫ forgetting a recent one; names holding control characters are left out, as Rex's changelog says. All four open in the palette: Rex's Insert Path opens beside the cursor, and its Go to Directory may type `cd` rather than open a tab (its keywords say both; Rex's app cannot be driven here). The recent paths are the app's, in settings.json; Rex shares them per host (phase 6). Rex's experimental New Quick Switcher (unit 4.4d) is the Developer page's New quick switcher, `client.setting.developer.experimental.new_quick_switcher`, off by default as Rex's app reads it (`boolForKey:`, from its binary), the palette offering Enable or Disable New Quick Switcher: on, Go to Anything, Go to Session and View Activity open one list, "Search sessions, tabs, and panes…", at its Blocks, Sessions or Activity view (Tab and ⇧Tab, or a click, change the view), its rows under their host and, but for sessions, their session, each with the state its program reports and how long ago ("Working 13s"); off, the lists above. Inferred, Rex's app not being one to drive here: which view Go to Anything opens at, the keys between views, and a block that reports nothing showing no state. The command palette (unit 4.4d) searches commands, sessions and tabs, "Search commands, sessions, and tabs": for what is typed, the tabs of every session first, under Tabs with their host and session, then the sessions (where Rex lists them is inferred), then the commands under Commands, those whose titles hold what is typed first; with nothing typed, the commands under their groups. A setting's command is named as Rex's palette names it, from its binary (Enable or Disable, Show or Hide, Change): a choice's or a number's shows its value and a › that opens its values, or a field for a number; the footer offers Change Keybinding (⌘↩), which records a shortcut for the selected command as Change Shortcut… does, and Action (↩). Checked in a built scratch app. ⇧⌘G, which Rex's table gives Find Previous too, is Find Previous's while the find bar is open and Go to Directory's otherwise, and the menus show it on the one it runs then (story 64).
67. As a user, I want Quick Look (`⌘Y`), so that I can preview a file named on screen. Done (unit 4.6), macOS only: Quick Look shows Quick Look's panel of the web links and the files the focused pane shows, in the order they show, a path read from the pane's directory and its line number left off, folders left out; with none, a notice says there is nothing to preview, as Rex's does. Elsewhere it is left out (README, Platforms) and says so. What shows is read through GoRex's copy of MyGo (the view's rows), so a pane scrolled back previews what it shows then. Rex's Quick Look of the link under the pointer and of remote hosts' files (phase 6) are left out.
68. As a user, I want the notice banner and Dismiss Notice (`⇧⌘.`), so that in-app notifications behave as in Rex. Done (unit 4.4b): while the app is in front, what a program asks of the user (story 109) and a desktop notification (story 77) from a pane out of sight show as a notice at the top of the front window, with the state's icon or a bell, the tab's name and the message; it goes after 6 seconds, stays while the pointer is on it, goes to its pane on a click (unchecked in a built app), and goes once the pane is seen. Checked in a built scratch app: a program notification's notice, Install Rex for Agents' notice, Dismiss Notice through `client.perform`, the Dock badge's count and a blocked tab's pulse. Dismiss Notice (`⇧⌘.`, View menu) puts it away, else the error banner. Install Rex for Agents says what it did in one. Rex's notice position (the In-App Notifications setting, phase 7), its timing and look are unpublished; these are GoRex's own.
69. As a user, I want Rex Diagnostics (`⇧⌘,`), Copy Version Info, Copy Debug Info and Restart Server…, so that I can troubleshoot. Done (unit 4.6): Copy Version Info copies the app's version and the server's, each with its platform and commit, and the server's API revision; Copy Debug Info copies a report of those, the Mac, the server (process, start, sessions, configuration, where it listens), its clients and the app's windows; each says so in a notice, as Rex's do. Restart Server… asks, then stops the server and starts it again (on macOS as its launchd job), and each window shows its session again on the new connection, the server having restored them. Rex Diagnostics opens a window of the server's report, with those three as buttons, and a call of any of the server's methods with its answer, as Rex's Rex API page has. Left out of Diagnostics: Rex's event stream, Network timeline, GPU page and hub inspector; their text and layout are GoRex's own.
70. As a user, I want Toggle Visibility as a global hotkey, so that I can summon GoRex from any app. Done (unit 4.6): Toggle Visibility hides the app when one of its windows is in front, else brings it to the front (macOS hides and shows the app; elsewhere its windows minimise and come back). Change Shortcut… records the key of Toggle Visibility, and of Toggle Quick Terminal, as a global shortcut, as Rex's Global Shortcuts group has them: kept in settings.json, not the keymap, and registered with the system (Carbon's hot keys on macOS, as Rex's, through mygo's GlobalShortcut) as the app starts and when one changes; pressed with no window open, it opens one. Toggle Quick Terminal shows a window over every app and space, at the top of the display with the pointer, its whole width and two fifths of its height, on a session of its own kept across launches, without the sidebar; it hides once another window takes the focus, and its toggle hides it while it is in front. Rex's Quick Terminal settings (edge, size, display, host, style, keeping it on top, hiding in screen sharing) are phase 7's (7-look-settings.md); these are GoRex's defaults. A global key's press was not checked in a built app: posting one would reach the user's other apps.

### From Rex's changelog (phase 4)

Rex's changelog, audited 4 December 2026 against this plan, lists these as missing from it.

97. As a user, I want `⌘`-click on a web address or a file path a program printed to open it, paths relative to the pane's directory, with a line number, quoted or with spaces included, with Copy Link and Show in Finder on its menu, a question before a link opens another app, and container and remote-login commands not taken for links, so that links in the terminal work as in Rex (`client.url.open`).
98. As a user, I want to drag a pane onto a tab or between tabs, tear a tab off into a window of its own that its old window still lists, `⌘`-drag panes and `⌃⌘`-drag floating panes, drag a tab onto panes to merge it, a floating pane onto the tab bar to make it a tab, tabs between sessions and sessions to reorder them, shift-click to select several tabs, and Escape to cancel a drag, so that I can rearrange by hand as in Rex.
99. As a user, I want a file I drop or paste into a terminal, or choose with Insert File… or Insert Photo…, typed in as a shell-quoted path the program can read, an image pasted for an agent saved to a file first, and a folder dropped on the Dock icon opened, so that files reach programs as in Rex.
100. As a user, I want quitting and reopening GoRex to bring back each window with its place, size, full-screen state and session, the sidebar's width and fold, collapsed sessions and minimised floating panes, so that I pick up where I left off. Done (unit 4.6d): settings.json keeps the app's windows (`windows`), each with the key mygo keeps its place, size and full screen under in window-state.json (`main`, `window-2`…), its session, and its sidebar's width, fold and collapsed sessions, as Rex's app keeps its open windows (`restoredFrameDescriptor`, `restoredIsFullScreen`, `restoredSidebarWidth`, `restoredIsSidebarCollapsed`, `restoredCollapsedSessions` in its binary); the list is written as a window changes and as the app quits, before its windows close. The next launch opens each again on its session while the server has it and no other window shows it (else the first free one), the quick terminal apart, which keeps its own session (`TestWorkspaceRestore`). The sidebar's edge drags its width (180 to 420 points, GoRex's: Rex's limits are unpublished) and a double click gives back the default. Minimised floating panes come back as the server keeps them (story 62). Checked in a built scratch app under its own bundle ID, HOME and GOREX_DIR: two windows came back on their sessions, the second's sidebar hidden, after quitting through AppleScript. Not seen there: full screen and the frames drawn (the screen was locked). Left: a minimised window, its space and which window had the focus, which Rex's app keeps (`restoredIsMiniaturized`, `restoredSpaceIdentifier`, `restoreLastFocusedSession`); mygo keeps no minimised state. A new window's sidebar starts at the default, not at the last width set (Rex's `Workspace.sidebarWidth` may be that default: inferred).
101. As a user, I want closing a pane, tab or window whose programs are busy, blocked, unread or just finished to ask first, naming them, and a close shortcut pressed while that question shows not to close anything, so that I do not lose work by accident. Done (unit 4.6e): closing a pane, a tab (from the keys, its button, its menu or the sidebar), the other panes, the other tabs or the session asks first when a pane's program reports that it works, is blocked or has a done or failed record not yet seen, or a pane is marked unread or has output not seen (a bell, or a program that finished out of sight), in Rex's words from its app ("Did you mean to close this tab?", "… is still working", "… is waiting on a response", "… has a response you haven’t seen", "You marked this as unread to come back to", "This tab has new output you haven’t seen"); Cancel or Escape keeps everything, Close closes, and Close, Close Window or any close pressed while it asks closes nothing (`TestCloseConfirmation`). Closing an app window ends no work (its session goes on in the server) and asks nothing, as Rex's app has no question for a window. Inferred from Rex's binary, its app not driven: the buttons' names, and that a program reporting no state asks nothing. Left: Rex's question is a card whose rows each go to their program; GoRex's is mygo's alert with the rows as its message.
102. As a Mac user, I want a Dock menu (New Window, activity by session), Finder services to open a tab or session at a folder, AppleScript and Shortcuts actions, `rex://` links to settings, window titles in the Dock and Window menu, and a status menu with the versions, so that GoRex fits into macOS as Rex does. macOS only.
103. As a user, I want hovering a tab to show a card of its panes, each with its program, directory, status message and progress, clicking one to focus it, and tooltips to show shortcuts, so that I can see into a tab without opening it. Done (unit 4.6g): the pointer resting half a second on a tab, in the tab bar or the sidebar, shows a card below it or beside it listing the tab's panes, each with its name (a renamed pane's own, as Rex's changelog says), its program's tile, its program and directory, the progress its program reports and its state with what it says, wrapped; the focused pane is raised, and clicking a pane shows its tab with the pane focused (`TestHoverCard`). The card stays while the pointer is on the tab or the card, goes a moment after it leaves both, and goes on a click or a drag of the tab until the pointer leaves it. It is an overlay that takes no keys, so Escape still reaches the terminal. The Close Tab buttons, a session's New Tab button, the window's own Close button and the error banner's Dismiss now name their shortcuts in their tooltips, as every other button with an action already did. Checked in a built scratch app under its own bundle ID, HOME and GOREX_DIR, through the debug hook's `card`: the card beside the sidebar's row and below the tab bar's tab, with a renamed pane working at 40% on a long message. The pointer resting there was not seen in the built app (posting pointer events would move the user's own pointer); `TestHoverCard` drives it. Its delay, grace and look are GoRex's own, Rex's being unpublished (Rex's app has a `HoverCardView` with a section per pane, a progress pie and a working state, and a `HoverCardTip`). Left: Rex's cards list sub-agents; GoRex's show each pane's record that needs the user most.
104. As a user, I want images programs draw with the Kitty graphics protocol, placeholders and animation included, shown in the pane and kept across a reconnect, so that image viewers work as in Rex.
105. As a script author, I want `rex.ui` to ask the user, in the app's palette, for text, one choice from a list with icons, or several choices, so that `rex do` scripts can ask questions as in Rex (`client_prompt_requested`, story 22). Done: `rex.ui.input` and `rex.ui.pick` in an action of the configuration file ask every connected app not already asking, and return the text, the id chosen, the ids chosen in the items' order, or `{text = ...}` typed in place of an item, else nil and `cancelled`, `timeout`, `busy`, `no_client`, `unsupported` or `failed` and why; options as Rex takes them (`timeout` in seconds, at most an hour, 5 minutes by default; items as strings or tables; an unknown icon left out). The action's coroutine yields while the question waits, so the file's Lua runs other work and the asking connection's next requests run, the time not counting to the action's 30 seconds; a reload cancels it, the action failing with `conflict`. Called anywhere but an action's own body (a key's function, pcall, `rex.invoke`, a coroutine, a callback) it warns and fails; a `rex do` script gets `unsupported`; a client's scripts have no `rex.ui`, as in Rex. The server's `client_prompt_requested`, `client_prompt_ended` and `client.reply`'s checks of an answer match a throwaway Rex in `TestDifferentialPrompts` (37 cases) and the where probe. The app shows the question in the palette, its title and the action's above the field: a line to type, items with their icons, subtitles and details, a first row answering with the items picked when several may be, typed text when the question allows it; closing the palette cancels it. Checked in a built scratch app with a copy of the user's `init.lua`: `rex do pick` answered from the palette (the screen was locked, so the palette was driven through the debug hook, not seen).
106. As a user, I want a paste that could run commands to warn first, and only then, a middle click to paste the same way, shift-click to extend a selection, a click in a program that takes the mouse to clear a selection left behind, wide characters selected whole, and Shift with a copy mode movement to extend its selection, so that copying and pasting behave as in Rex.
107. As a user, I want the pointer hidden while I type, Writing Tools and AutoFill kept out of terminals, Look Up and input method windows at the cursor, dead keys and input methods such as Zhuyin working, and each terminal keeping its own input source, so that typing feels as it does in Rex.

## Units

Each unit ends at the done bar of the phase's brief; sizes are rough,
for ordering.

- 4.1 Sessions and windows: stories 55-57 and the inherited environment
  below. Done.
- 4.1b Rex's changelog folded into these specs (stories 93-118, and the
  checks phase 7 lists), and what a terminal gets matched with a
  throwaway Rex: `TERM_PROGRAM`, the login shell, and closing programs
  that ignore the hangup (1-server.md, Status). Done.
- 4.2 Tabs and panes: stories 59, 60, 61, 63.
- 4.3 Floating panes: story 62.
- 4.4 Sidebar and Activity: story 58, story 72's app side. Done.
- 4.4b Notices and notifications: stories 68, 77, 109 and 73's clearing once seen, on the program states 4.4 keeps (`applyStatus` in activity.go). Done.
- 4.4c Rex's two toolbar layouts, story 90's first half from phase 7: the sidebar layout as the default, Toggle Toolbar Layout, `⌘/` in either. Done.
- 4.5 Find, copy mode, prompts and scrolling: stories 64, 65 and the
  `client.scroll.*` actions. Done.
- 4.6 Navigation and the rest: stories 66, 67, 69, 70, and Toggle Quick
  Terminal. Done. Checked in a built scratch app under its own bundle ID,
  HOME and GOREX_DIR, by its state through the debug hook, the screen
  being locked: Go to Anything's rows, Insert Path typing a quoted name
  into a pane running cat, Go to Directory's tab starting in the folder,
  View Activity, Quick Look's panel shown with the pane's file and link,
  the Diagnostics window, the quick terminal's window and session,
  Toggle Visibility, Restart Server through launchd with both windows
  back on their sessions, and a test-only global shortcut registered
  with the system. Not seen: the panel, windows and palettes drawn, the
  quick terminal hiding on focus loss, a global key pressed. Left: a
  name with a space that `ls` prints is not one Quick Look finds (links
  and paths are 4.6a's).
- 4.6a Links and paths: story 97. Medium: finding links and paths on
  the screen, and the menu.
- 4.6b Dragging: story 98. Large: every drag needs the server's moves of
  4.2 and 4.3 and the sidebar of 4.4.
- 4.6c Files into terminals: story 99. Small.
- 4.6d Workspace restore: story 100. Medium. Done.
- 4.6e Close confirmation: story 101. Small, on the program states phase
  5 reports; busy and unread until then. Done.
- 4.6f macOS integration: story 102. Large: several system surfaces,
  each tested in a scratch app under its own bundle ID.
- 4.6g Hover cards: story 103. Small. Done.
- 4.6h Kitty graphics: story 104. Large: the app draws text alone today.
- 4.6i `rex.ui`: story 105. Medium: Lua, the palette and
  `client_prompt_requested`. Done.
- 4.6j Paste, selection and typing: stories 106, 107. Medium.
- 4.7 Every key of the user's `init.lua` in a built app,
  [mac-actions.txt](mac-actions.txt) with no phase-4 marks left, Linux
  runs, status.
- 4.8 Finished phases' gaps from Rex's changelog: story 93 and
  compressed terminal data (phase 1), stories 94-96 (phase 3).

## Found while using

Bugs found while trying installed builds, fixed in this phase rather than
as they come up.

- A server started from a shell keeps that shell's environment, and every
  terminal inherits it: GoRex launched with `open -a` from a Claude Code
  session gave its terminals `CLAUDE_CODE_CHILD_SESSION` and the session's
  other variables. Rex's server runs as a launchd job and starts clean
  however the app was opened. Start GoRex's server as Rex does, or give
  blocks the login environment rather than the server's own.
  Fixed (e0ebe9b): a throwaway Rex shows that Rex's server hands its own
  environment to its blocks, and launchd is what keeps it clean. On macOS
  the app now starts its server as a launchd agent, as Rex's app does,
  named after its socket (`dev.gorex.server.<sha256 of the endpoint>`),
  with launchd's environment, the home, GoRex's directory and Rex's PATH
  (`TestLaunchedEnvironment`). `rex server start` and the CLI's autostart
  still start a server with the shell's environment, and Linux and Windows
  apps keep theirs (shortcut in `internal/rex/launch_other.go`).
- The app's terminals answered programs' queries (device attributes,
  status, cursor position and the rest) while the server answered only
  OSC 7501's; Rex's server answers them all and its app none.
  Fixed (unit 4.3): the server answers every query as a throwaway Rex
  does (TestDifferential's terminal queries; XTVERSION names rex with
  GoRex's version, `TestTerminalVersion`), and the app drops what its own
  terminal answers (`TestQueriesAnsweredOnce`). It gives each block its
  colours with `set_theme`, light or dark as the window is, as Rex's app
  does, so that colour queries are answered (`TestColourQueries`).
  Shortcut: with the legacy key encoding, F3 with Ctrl, Alt or Shift
  (CSI 1;m R) reads as a cursor position report and is dropped too
  (`answer` in state.go), until mygo's terminal can be told not to answer.

- GoRex shows the sidebar (4.4) beside a top tab bar. Rex's default is its
  sidebar layout: tabs listed in the sidebar and no tab bar on top, `⌘/`
  hiding the sidebar, Toggle Toolbar Layout (`⇧⌘S`) switching to tabs on
  top. Story 90's two layouts come forward from phase 7 to the unit after
  4.4b, the sidebar layout the default.
  Fixed (unit 4.4c): the sidebar layout is the default, a window's sidebar
  showing until hidden, Toggle Toolbar Layout switches to tabs on top and
  settings.json keeps it (`TestToolbarLayouts`); details in story 90
  (7-look-settings.md). Rename Tab, which named the tab only in the tab
  bar, names it in the sidebar's row in the sidebar layout
  (TestPanesAndTabs). Checked in a built scratch app: both layouts, `⌘/`
  in each, the layout kept across a relaunch, and Rename Tab with the
  sidebar hidden.

- A tab's close button can miss for 160 ms after a tab's label changes: the
  tab to its right slides (tabs.go's `Position` transition) over the
  button, and mygo's hit test gives the press to the sliding tab, drawn
  later. Found by TestCloseButtons (d50f285 makes the test wait); not seen
  in the real app. Fix when mygo can be changed (hit test by settled
  bounds), or drop the slide.

- Rex's Command Palette searches commands, sessions and tabs at once
  ("Search commands, sessions, and tabs"): matching tabs of every session
  first under Tabs (host and session beside each), then Commands; a
  command that changes a setting shows its current value and a › opening
  its values ("Change Animation Style  Snappy ›"); a footer offers Change
  Keybinding (⌘↩) and Action (↩). GoRex's palette lists commands only.
  And Go to Anything with Rex's New Quick Switcher on (the user has it
  on): Sessions, Blocks and Activity views, rows grouped by host then
  session, each with its state and age ("Done 22h", "Idle 1m"); GoRex's
  is one flat list. `developer.experimental.new_quick_switcher` is a real
  setting, not "not needed". Unit 4.4d, the user's find (5 Dec). Fixed
  in 84d4e7a (story 66).

- A session renamed by another client (an agent's `rex session rename`)
  kept its old name in the sidebar and the lists until a session was
  created or closed: the app heard `session_label_changed` as a server
  event, where the server sends it, as Rex's does, inside
  `session_event`. Found by 4.4d's tests; fixed in 84d4e7a.

- A pane the app takes from the server's snapshot when it attaches (after
  the app restarts) has no prompt marks, so Jump to Prompt finds none
  until new output is marked. Found by 4.5's merge check.
- Two bound keys pressed quickly could reach the server in either order:
  the app sent `client.key` and `client.action` each from a goroutine of
  its own, and the server runs them in the order they arrive. Fixed (lane
  C): `Client.InOrder` sends each key's call after the one pressed before
  it, without waiting for its response, so a long action or one asking a
  question holds up no later key (`TestKeyOrder`).
  Typed text overtook a key's action the same way: GoRex's terminal wrote
  it with `com.superlogical.terminal.write`, which the server does not
  order, from MyGo's input queue on a goroutine of its own. Rex's app
  sends what is typed as `block.event` (its binary's TerminalInput builds
  a `"method":"block.event"` request; the key, paste, mouse, wheel and
  focus payloads are the ones TestDifferential's "input events" compares
  with a throwaway Rex). Fixed (lane C): MyGo's terminal hands its input
  (keys, text, pastes, mouse, wheel, focus) to the app as events on the UI
  thread (`terminal.Options.Input`), and the app sends each as
  `block.event` in turn (`InOrder`); the server encodes it as the
  program's modes ask (`TestTypedOrder`). And the app's focus and layout
  calls, made with `Client.Call` on the UI thread, could go out before a
  key's call sent before them: every method the server orders now takes
  its turn as `InOrder`'s do (`TestFocusOrder`).
