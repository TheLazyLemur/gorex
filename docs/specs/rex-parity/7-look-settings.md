# Rex parity, phase 7: Look and settings

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** Look and settings: themes, imports and the theme editor, typography, cursor, padding, toolbar layouts and tab placement, the Shortcuts page, settings search, onboarding.

## User Stories

### Look and settings (phase 7)

86. As a user, I want Rex's settings, grouped as Rex groups them (Integrations, Notifications, Server, Interface, Themes, Terminal, Remote Hosts, Developer), so that every setting is where I expect.
87. As a user, I want light and dark themes chosen separately, Change Theme…, Switch Appearance Mode and Import Theme File (Ghostty and iTerm themes), so that I can match my other tools.
88. As a user, I want typography, advanced font, colours, cursor, keyboard, scrolling, resizing, selection (including copy on select), links, path browser, titles and shell settings, so that the terminal behaves as I like.
89. As a user, I want Interface settings (appearance, toolbar, tab behaviour, tab icons, panes, window, padding, active pane, splits and focus including focus follows mouse, gestures, animation, launch), so that the app looks and behaves as I like.
90. As a user, I want both toolbar layouts (`⇧⌘S`), Reveal Toolbar (`⌥⌘T`) and Reveal Pane Header (`⌥⇧⌘T`), so that I can choose a compact or full layout. Done so far (phase 4, unit 4.4c): the two layouts. The sidebar layout is the default, its tabs listed in the sidebar and no tab bar; the sidebar takes the title bar's place, its top row holding the sidebar's button and those of the command palette and a new tab beside the window's controls, and the host at the sidebar's top. Toggle Toolbar Layout (`client.tab_style.toggle`, `⇧⌘S`, View menu) switches every window to tabs on top, the title bar holding the host, the tabs and the same buttons, and back; settings.json keeps the choice as `tabStyle`, `horizontal` or `sidebar`, the values of Rex's own `Workspace.tabStyle` setting (from Rex's binary). Toggle Sidebar (`⌘/`) hides the sidebar in either layout, the sidebar layout then showing a title bar without tabs (Rex floats its buttons over the top pane's header instead, from its binary's `floatsTitleRowActions` and `reservesTrafficLightSpace`: inferred, unchecked). Where the window's controls take the title bar's right side (Windows, Linux), the sidebar layout keeps a title bar above the sidebar. A window's sidebar shows until hidden, and its fold comes back after a relaunch (story 100). Its tab rows show a close button under the pointer, as the tab bar's tabs do (Rex's sidebar rows have one, from its binary), and Rename Tab names the tab in its row, showing the sidebar first (GoRex's own: Rex's way is unpublished). Left: Reveal Toolbar, Toolbar Behavior, Reveal Pane Header, and tabs on the left, right or bottom (story 116).
91. As a new user, I want Open Onboarding Session…, which imports keybindings and themes from tmux, Zellij and Ghostty and sets up agents, so that I can start quickly.
92. As a user, I want Copy Config File Path, so that I can find `init.lua`.

### From Rex's changelog (phase 7)

Rex's changelog, audited 4 December 2026 against this plan, lists these as missing from it.

115. As a user, I want to create, duplicate and edit themes with a colour picker, the 256-colour extended palette generated or set colour by colour, separately for light and dark, Display P3 colours marked, so that I can tune colours as in Rex.
116. As a user, I want the tabs above, below, left or right of the panes, so that the window is laid out as I like.
117. As a user, I want a Shortcuts settings page listing every action with its key and where the key comes from, to record, remove and reset keys with a warning when one is taken (and a question before a reset takes one), to copy them as Lua, its filter focused with `⌥⌘F`, and changes to the shortcuts file on disk taken up at once, so that I can manage keys without editing `init.lua`.
118. As a user, I want to search Settings with `⌘F`, and a General page, so that I can find a setting by name.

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
