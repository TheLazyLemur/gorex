# Rex parity, phase 7: Look and settings

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** Look and settings: themes, imports and the theme editor, typography, cursor, padding, toolbar layouts and tab placement, the Shortcuts page, settings search, onboarding.

## User Stories

### Look and settings (phase 7)

86. As a user, I want Rex's settings, grouped as Rex groups them (Integrations, Notifications, Server, Interface, Themes, Terminal, Remote Hosts, Developer), so that every setting is where I expect. Done (unit 7.1): Settings… (`client.settings`, `⌘,`, the app menu) opens a window of Rex's pages in the order of Rex's app (server; General, Remote Hosts; Interface, Themes, Terminal, Shortcuts; Integrations, Notifications; Developer, from its binary: the groups' dividers are GoRex's guess at how it shows them), each setting in Rex's section under Rex's title, from Rex's Mac Settings page (5 December 2026); the help is GoRex's. The settings GoRex had moved there: Color scheme (Interface › Appearance), Toolbar layout (Interface › Toolbar, Right listed as unit 7.3's), Font size (Terminal › Typography), Animate blocked tabs (Notifications › Program Activity), the quick terminal's Shortcut (Interface › Quick Terminal); also Server status and Installed (Server), Label and Remote Control (General › Client Info, Rex's refusal code for an action refused is unpublished: GoRex answers `refused`), the remote hosts with Add and Remove (Remote Hosts), Developer Mode and Local API URL (Developer). Every other setting is listed, disabled, naming what brings it (units 7.2, 7.3, phase 6, out of scope). A setting's `client.setting.*` action takes Rex's arguments (a toggle's `value` else toggled, a choice's else the next, a number's `value`, `increase`, `decrease`, `reset`, a state's switches), and settings.json keeps each under the name Rex's app keeps it (`Workspace.*` in its binary) (`TestSettingActions`, `TestSettingsSearch`). Rex's live Mac Actions page now also lists `client.setting.interface.tab_closing.last_tab` and retitles `interface.launch.show_window` "Show a Window When Rex Opens": mac-actions.txt still has the 4 December list.
87. As a user, I want light and dark themes chosen separately, Change Theme…, Switch Appearance Mode and Import Theme File (Ghostty and iTerm themes), so that I can match my other tools.
88. As a user, I want typography, advanced font, colours, cursor, keyboard, scrolling, resizing, selection (including copy on select), links, path browser, titles and shell settings, so that the terminal behaves as I like.
89. As a user, I want Interface settings (appearance, toolbar, tab behaviour, tab icons, panes, window, padding, active pane, splits and focus including focus follows mouse, gestures, animation, launch), so that the app looks and behaves as I like.
90. As a user, I want both toolbar layouts (`⇧⌘S`), Reveal Toolbar (`⌥⌘T`) and Reveal Pane Header (`⌥⇧⌘T`), so that I can choose a compact or full layout. Done so far (phase 4, unit 4.4c): the two layouts. The sidebar layout is the default, its tabs listed in the sidebar and no tab bar; the sidebar takes the title bar's place, its top row holding the sidebar's button and those of the command palette and a new tab beside the window's controls, and the host at the sidebar's top. Toggle Toolbar Layout (`client.tab_style.toggle`, `⇧⌘S`, View menu) switches every window to tabs on top, the title bar holding the host, the tabs and the same buttons, and back; settings.json keeps the choice as `tabStyle`, `horizontal` or `sidebar`, the values of Rex's own `Workspace.tabStyle` setting (from Rex's binary). Toggle Sidebar (`⌘/`) hides the sidebar in either layout, the sidebar layout then showing a title bar without tabs (Rex floats its buttons over the top pane's header instead, from its binary's `floatsTitleRowActions` and `reservesTrafficLightSpace`: inferred, unchecked). Where the window's controls take the title bar's right side (Windows, Linux), the sidebar layout keeps a title bar above the sidebar. A window's sidebar shows until hidden, and its fold comes back after a relaunch (story 100). Its tab rows show a close button under the pointer, as the tab bar's tabs do (Rex's sidebar rows have one, from its binary), and Rename Tab names the tab in its row, showing the sidebar first (GoRex's own: Rex's way is unpublished). Left: Reveal Toolbar, Toolbar Behavior, Reveal Pane Header, and tabs on the left, right or bottom (story 116).
91. As a new user, I want Open Onboarding Session…, which imports keybindings and themes from tmux, Zellij and Ghostty and sets up agents, so that I can start quickly.
92. As a user, I want Copy Config File Path, so that I can find `init.lua`. Done (unit 7.1): `client.config.copy_path` copies the configuration file's path and says "Copied config file path", as Rex's does; the Shortcuts page has it too (`TestCopyConfigFilePath`).

### From Rex's changelog (phase 7)

Rex's changelog, audited 4 December 2026 against this plan, lists these as missing from it.

115. As a user, I want to create, duplicate and edit themes with a colour picker, the 256-colour extended palette generated or set colour by colour, separately for light and dark, Display P3 colours marked, so that I can tune colours as in Rex.
116. As a user, I want the tabs above, below, left or right of the panes, so that the window is laid out as I like.
117. As a user, I want a Shortcuts settings page listing every action with its key and where the key comes from, to record, remove and reset keys with a warning when one is taken (and a question before a reset takes one), to copy them as Lua, its filter focused with `⌥⌘F`, and changes to the shortcuts file on disk taken up at once, so that I can manage keys without editing `init.lua`. Done (unit 7.1): the Shortcuts page lists every action under its group, the global ones first and the configuration file's actions last, each key with where it comes from (Default, the file and line, Settings), a button that removes it and Record… that adds one; Reset drops what Settings changes of the action, asking first when that takes back a key recorded for another action; a key two actions share says so; Copy as Lua writes the recorded layer as `rex.unbind`/`rex.bind` lines; Reset All asks, then drops every recorded key; ⌥⌘F focuses its filter. GoRex keeps the recorded layer in settings.json, which it reads again within a second when another program changes it (`TestShortcutsPage`, `TestResetShortcut`, `TestSettingsFileTakenUp`). Left: keys in modes are not listed; the Edit menu's keys cannot be recorded (as Change Shortcut…).
118. As a user, I want to search Settings with `⌘F`, and a General page, so that I can find a setting by name. Done (unit 7.1): `⌘F` focuses the search field, whose words find settings by page, section, title and help on every page, each shown under its page and section and usable there (`TestSettingsSearch`); the General page holds App Version (out of scope), Client Info, App Icon and Startup (unit 7.3), as Rex's does.

## Checks

Questions Rex's changelog leaves open, settled against Rex's Mac Settings
page and the installed Rex app when this phase starts:

- The quick terminal: what settings Rex has for it (its own global
  shortcut, its startup command, where it appears), none of which a story
  names; story 88 or 89 takes what Rex has. Toggle Quick Terminal itself
  is phase 4's (unit 4.6).
- Pane material: whether "Glass" and "Regular" are values of Pane Style
  (`client.setting.interface.panes.density`) or a setting of their own,
  and how inactive pane opacity and the experimental advanced appearance
  sit with it; story 89 takes what Rex has.
