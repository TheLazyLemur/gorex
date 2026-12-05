# UI audit: Rex's Mac app against GoRex (lane A, 5 Dec)

What GoRex's Mac app does differently from Rex's, ranked by how much it
shows in daily use, and grouped into fix units. The sidebar comes first:
the user named the session hierarchy, font sizing and navigation, and the
first screenshot pair is of the sidebar.

## Sources and how to read the tags

- **Shot 01**: `rex-shots/01-rex.png` (the user's Rex, dark, sidebar
  layout) and `01-gorex.png` (GoRex at 2b7aabf/d8af934), both 235 × 1281
  px. GoRex's selected row measures 30 px, its `rowH`, so the shots are
  1 px = 1 pt. Measured with a pixel profiler (row runs, x extents,
  brightest pixel per run; not committed). Rex's sidebar is 250 pt wide in
  its settings, so its shot is cropped at the right: right-hand insets in
  Rex's shot are not measurable.
- **Prefs**: the user's Rex preferences, read only (`plutil -p`):
  `darkThemeID` charcoal-atelier, `interfaceStyle` useTheme,
  `paneDensity` comfortable, `tabStyle` vertical, `sidebarTextPointSize`
  13, `sidebarWidth` 250, `sidebarShowsNavigation` false.
- **themes.json**: Rex's design tokens (semantic colours per theme).
- **MS-x**: Rex's `MaterialStyles-x.json`, flattened to path = value.
- **Swift**: Rex's type metadata (`ipsw swift-dump`): type, field and case
  names. Rex's binary is stripped, so numbers live in code and are not in
  this audit unless measured from a shot.
- **str**: a string in Rex's binary.
- Each finding is **seen** (in a shot or in Rex's data) or **inferred**
  (from names alone, unconfirmed).

Charcoal-atelier's semantic colours, used below: canvas #161616, surface
#1a1a1a, surfaceSubtle #1d1d1d, surfaceRaised #262626, content #d5d2cd,
contentSecondary #8e8c89, contentTertiary #706f6c.

## 1. Sidebar (the user's main complaint)

### 1.1 The hierarchy is inverted — seen

Rex's sidebar has four row kinds and no session row (Swift
`SidebarRow`: `hostHeader`, `newSession`, `tab`,
`disconnectedHostsHeading`, `disconnectedHost`). A session is a list
*section* whose title is a small heading (`SidebarSectionID.session`,
`SidebarRowAnimator.RowKind.heading`). The tabs are the rows. In shot 01:

| Rex (shot 01) | GoRex (shot 01, code) |
|---|---|
| Host: laptop or globe icon at x 10–26, name at x 38, ~13 pt, dimmed (brightest #9b9995). No chevron. | Host: chevron + server icon + name, weight 650, `textMuted` (`host.go:154`). |
| Session: plain label at x 10 (aligned with the tab icons), ~11 pt, dimmest text (#747370, about content at 50%). No chevron, no `+`. | Session: chevron + name, 13 pt, weight 500 (650 if current), **brightest** text #f3f3f7 (`sidebar.go:261`). Reads as a sibling of the hosts and as more important than its tabs. |
| Tab: 20 × 20 icon at x 10, title at x 37, 13 pt; unselected #9b9995 (content at ~70%), selected #d5d2cc (content). | Tab: indented 20 pt, 21 × 16 tile stack, title 13.5 pt (`size + 0.5`), `textMuted`/`text` (`sidebar.go:366`). |
| No machine block, no "Sessions" heading. | Host chip "Dan's MacBook Pro / MacBook Pro" at the top (`sidebar.go:136`, `host.go:18`), and a "Sessions" heading with `+` (`sidebar.go:191`). |

So Rex goes host (medium) → session (small, dim) → tab (primary), all on
one left edge; GoRex makes the session the loudest row and indents tabs
under it. This is most of "the session hierarchy feels off".

**Fix (unit S1):** session header becomes a section label (11 pt,
content at 50%, x aligned with the tab icons, no chevron); host header
loses chevron and server icon and takes its own symbol (laptop for this
Mac, globe for a remote, as `SidebarHostPresentation.symbolName`), 13 pt
regular, content at ~70%; tabs lose the 20 pt indent; remove the host chip
and the "Sessions" row from the sidebar. Folding a session moves to
clicking its label and its context menu (Rex keeps
`collapsedSessionIDs`; how a fold is shown is **inferred**, needs a shot
of a collapsed session).

### 1.2 Vertical rhythm — seen

Rex, centre to centre: tab to tab 32 pt; session label to its first tab
30.5; last tab to the next session label 33.5; host to its first session
label 27; the second host sits ~16 pt lower than the 32 pt pitch would put
it (a section gap above each host after the first,
`ListSection.gapAbove`). GoRex: every row 30 pt (`rowH`), the session
header a full 30 pt row, no extra gap above a host.

**Fix (S1):** tab rows 32 pt; session heading ~22 pt tall with the text
on its baseline so heading → tab is ~30; ~16 pt gap above every host
header after the first.

**Done (S1):** the measures fit a host heading 20 tall with 21.5 above
every one after the first (tab → next host 47.5), a session label 32
tall with its name 17.5 below its top (label → tab 30.5, tab → label
33.5), tabs 30 tall every 32; the list 2 below the
title row (host at 56). Folding: a click on the session label or the host
heading, or their menus, as before; a folded one shows its chevron
(pointing right) and, for a session, its tabs' state and count. The
host chip's details (model, chip, memory, server pid) are now only in the
tabs-on-top layout's title bar, Rex having none in its sidebar. New
Session moved from the "Sessions" heading to the footer (a piece of S3),
and to the host heading's `+`.

### 1.3 Surface: card against flat canvas — seen

Rex's sidebar is the window's own backdrop: flat #121212 from the window
edge to the panes, no card, no border (MS-UseTheme
`window.backdrop.role = theme:canvas`). GoRex draws a card: #242424,
0.5 pt border, radius 12, inset, over a #161616 window
(`sidebar.go:128`). GoRex's sidebar is twice as bright as Rex's and boxed.

**Fix (S2):** in the sidebar layout, no card: the sidebar paints nothing
of its own over the window background.

### 1.4 Selected and hovered tab — seen

Rex: a capsule (radius ≈ height / 2), 30 pt tall, fill #393939 with a 1 pt
lighter edge #484848, spanning the sidebar from its left edge. That is
MS-UseTheme `tabSelection`: backdrop `theme:surfaceRaised`, an overlay
fill of white at 50%, an inner stroke white 10% plusLighter, an outer
stroke black 20% 0.7 pt. Hover: MS-UseTheme `tabHover.backdrop` white 5%.
GoRex: radius 8, `tabActive` white 14% (#424343), a drop shadow, no edge
(`sidebar.go:371`).

**Fix (S2):** selection and hover from the active material style's
`tabSelection`/`tabHover` (see 3.2); capsule radius.

### 1.5 Tab icon — seen

Rex: one 20 × 20 rounded-square block icon (the Claude glyph, a dark tile
with a green prompt for a shell), from `SuperBlockIcons` (Assets.car).
GoRex: a 21 × 16 tile with a white rim, up to three stacked
(`tabs.go:252`). In shot 01 GoRex shows a teal shell tile on a tab titled
"Claude Code installat…": either the program was not recognised or the
pane had no program yet; cause **not checked**.

**Fix (S2):** a single square 20 pt icon in the sidebar (stacking only
where Rex shows it, unknown: **inferred** none in the sidebar,
`TabPresentation.blockIcons` is a list). Separate small task: why that
Claude tab got a shell tile.

### 1.6 Hover affordance — corrected (S2)

The `•••` in shot 01 is not a hover menu. Its row has no hover fill (the
pixels beside it are the canvas, #121212), its middle dot is brighter than
the others (#b9b6b1 against #666562), and Rex's `TabItemView` has no more
button: it has a close button (`loadedCloseButton`, `closeButtonFrame`,
`allowsClosing`) and `statusIndicator: TabStatusIndicatorView`, whose
fields are `dotLayers`, `dotsAreTraveling` and `locksPhaseToClock` (Swift).
So the dots are Rex's working indicator, a lit dot travelling along three,
on a tab whose program works (the Claude tab writing this audit). The
`moreButtonFrame` of `SidebarLayout.Chrome` belongs to the title row's
overflow buttons. `SessionHeaderView` has `newTabButton`, `chevronView`,
`showsControls`, `isHovered`; `HostHeaderView` has `newSessionButton`,
`chevronView`, `progressIndicator`, `actionCapsule` (Swift): a session
label and a host heading show a fold and a `+` under the pointer
(**inferred**: where they sit; not in a shot).

**Done (S2):** the tab keeps its `×` on hover; three working dots (4 pt,
5.5 apart, ending 8 pt short of the row's end) on a tab whose program
reports working without a progress (**inferred**: which states; a
progress keeps its ring); the session label's `+` New Tab and the host's
`+` New Session and the fold's chevron at their right under the pointer.

### 1.7 Title row — seen (user's note)

Rex: traffic lights, sidebar toggle; at the right Activity (an eye with a
badge dot), Command Palette (⌘), New Tab (+) (Swift
`SidebarLayout.Chrome`: `activityButtonFrame`,
`commandPaletteButtonFrame`, `newTabButtonFrame`, and back/forward
frames shown only with `sidebarShowsNavigation`). GoRex: toggle, ⌘, +
(`view.go:183`); Activity lives in the footer.

**Fix (S3):** Activity button in the title row before ⌘, its badge the
attention dot `sidebarToggle` draws now; Back/Forward buttons when Show
navigation buttons is on (`client.navigate.back/forward` exist).

**Done (S3, Activity):** the eye in every title row before ⌘ (the
sidebar's, the tabs-on-top bar's, the bar of a hidden sidebar), as Rex
has an `ActivityButton` in both `SidebarView` and `HorizontalTabBarView`;
⌘. and a click toggle Activity, its menu groups it; the footer's button
is gone. Seen: Rex's `ActivityButton` holds `badge: AttentionBadge?`,
`isOn`, `wantsAttention`, `offTitle`/`onTitle`, and `AttentionBadge` only
`layer` and `isShown`: the badge is a dot, it counts nothing. In shot 01
it is 7–8 pt across, its centre 7 right of and 5 above the eye's, in
#8c9fb2, charcoal-atelier's `info` (#8e9fb2), knocked out of the eye by
a ring of the backdrop; the buttons sit 29–30 apart (GoRex's now 30, from
32). Inferred: the badge shows on what GoRex's hidden-sidebar dot shows
on (a tab not muted blocked, failed, done or unread; Rex's
`activityWantsAttention`), also while Activity is on; the on state's face
(GoRex keeps its selection fill); the eye is SF Symbols' `eye` (its name
too short to be among the binary's strings), drawn with Lucide's. Its
colour is GoRex's `working` until S5 gives the chrome the theme's `info`.
In the tabs-on-top layout Rex's eye opens a popover
(`onToggleActivityPopover`); GoRex's shows Activity in the sidebar.

### 1.8 Footer — seen (icons), inferred (behaviour)

Rex: three icons, no text: at the left the filter button
(`line.3.horizontal.decrease.circle`); at the right New Session (stacked
windows; `rectangle.stack.badge.plus` **inferred**) and Add Remote Host
(globe). Swift `SidebarFooterView`: the filter button expands into a
search field (`isFilterExpanded`, `isFilterPinned`, `clearButton`), and
opens a host filter popover (`SidebarHostFilterPopoverView`: All Hosts,
Online Hosts, a checkbox per host, Show idle processes, Group by session
or priority; prefs `sidebarShownHostIDs`,
`sidebarShowsOnlyOnlineHosts`, `sidebarHostFilter`). GoRex: an always
open "Filter" field and an Activity button (`sidebar.go:151`), no host
filter, New Session as the "Sessions" `+`.

**Fix (S3):** footer of three icon buttons; the field opens from the
filter button and closes when empty and unfocused; New Session and Add
Remote Host buttons; host filter popover (hosts, online only, idle
processes, grouping) applied to the list.

**Done (S3, footer):** three icon buttons, no text: the filter button
15 in from the sidebar's edge, its centre 24.5 above the window's
bottom (both measured in shot 01), New Session and Add Remote Host 30
apart at the right, their icons drawn after `rectangle.stack.badge.plus`
and `custom.globe.badge.plus` (a plus badge at the lower left, seen).
The filter button opens the host filter popover and its icon fills
while the filter hides a host (Rex has both
`line.3.horizontal.decrease.circle` and its `.fill`); the field is the
space beside it, shown under the pointer, open on a click or Focus Tab
Filter, closed when empty and left, with a clear button, Add Remote
Host hidden while a query is typed (`hidesRemoteHostButtonForQuery`).
**Inferred** from the field names (`filterContainer` with its own hover
and focus request, `filterButton`, `hostPopover`): which of the two
the button opens; a shot of Rex's footer under the pointer and with its
popover settles it. The popover: All Hosts, Online Hosts, a tick per
host (this Mac and every remote host), and in Activity Show Idle
Processes, Group by Priority and Group by Session (Rex's `HoverTarget`
cases; their order is inferred); it applies to the tabs and to
Activity, with Rex's empty states ("No hosts are selected", "All hosts
are offline", "The selected hosts are offline", strings of
`SidebarView+Activity.swift`). Remembered in settings.json under Rex's
keys `sidebarShownHostIDs` (nil all, empty none) and
`sidebarShowsOnlyOnlineHosts`; Rex's newer `sidebarHostFilter` is one
`HostFilter {selectedHostIDs, onlineOnly}`, its encoding unknown.

**"This Mac" with one host — not settled.** GoRex heads the hosts only
when there is a remote host (connected or let go), as before. Rex's
metadata does not say: `SidebarRow.hostHeader` exists for every host,
and `RowTransition.insertingHostHeaders` animates headings in, which
fits headings that appear with a second host but also a host
connecting. Needs a shot of a Rex with no remote host.

### 1.9 Keyboard navigation — inferred (Swift), GoRex seen

Rex's sidebar is a keyboard list (Swift `ListView` with `ListKeymap`,
`ListKeyInterpreter` with counts and chord timeout, `typeSelect`; fields
`_isSidebarFocused`, `_focusedSidebarSection`; `SidebarNavigationStop`,
`sidebarStopSteppingFrom`). `ListMotion` gives the set: up/down with a
count, page up/down, half page, first/last, extend up/down/to
first/last, select all, toggle, activate, delete, cancel, choose by
ordinal, choose last. GoRex's sidebar has no keyboard focus: the only key
is Return in the filter opening the first match (`sidebar.go:164`).

**Fix (S4):** the sidebar as a focusable list: arrows move, Return opens,
Escape gives the pane back, Home/End, Page Up/Down, type-select, ↓ from
the filter into the list; ⇧-arrows extend a selection of tabs (GoRex
already has `pickTab` for ⇧-click). Which keys map to delete, toggle and
half page is unpublished: take ⌃D/⌃U and gg/G only behind Vim motions.

**Settled (S4, lane C):**
- `_isSidebarFocused` and `_focusedSidebarSection` are the Settings
  window's sidebar (`SettingsSidebarView`, `RexDiagnostics.Section`), not
  the workspace's: Rex has no action that focuses its tab list (seen:
  mac-actions.txt has only `client.sidebar.filter.focus`, ⌥⌘F). Its
  `Model` keeps `focusTabFilter` and `_paneYieldingKeyboardToTabFilter:
  BlockID` (seen), so the keyboard reaches the sidebar through the tab
  filter, and the pane has it back after. That the filter's keys move the
  list's highlight is **inferred** (`SidebarListView` is a `ListView`,
  which holds the `ListKeymap`).
- The keys: `ListKey` is up, down, left, right, pageUp, pageDown, home,
  end, return, escape, delete, forwardDelete, tab, space and a character,
  each with modifiers (seen); which stroke gives which `ListMotion` is in
  stripped code (`ListKeymap.bindings`), so the mapping is **inferred**
  from the names. `SidebarNavigationStop` is a tab and, in Activity, a
  block (seen): the stops are tabs and panes, not headings.
- Vim Motions in List Search Fields (`Workspace.listSearchVimMotions`,
  seen): "⌃J and ⌃K move the highlight in the command palette and
  pickers. Off, ⌃K deletes to the end of the line." No other key is named.
- The palette's search field sends `TextCommand` moveHighlight(by),
  moveHighlightToEdge(first), moveHighlightByPage(ListMotion),
  chooseHighlighted(alternate), cancel, popPage, drillIntoHighlighted,
  completeHighlighted (seen); its panel claims list keys from a key
  monitor (`onClaimsListKeyPress`, `KeyEventMonitor.heldListKeyCode`).

GoRex now (listkeys.go): one `listKeys` for the sidebar's filter, the
palette and the quick switcher: ↑/↓, Page Up/Down, Home/End, ⇧ with any
of them extends (the sidebar picks the window's tabs from the anchor, as
⇧-click does; the palette moves), ⌃J/⌃K behind the setting. ⌥⌘F
highlights the tab shown; typing highlights the first match; Return opens
the highlighted tab or pane; Escape clears and gives the pane back, as
before. Go to Tab's keys (⌘1–⌘9) choose the palette's row of that number
while it is open (`choose(ordinal)`; which keys is inferred). Not built:
counts and chords (`allowsCounts`, `chordTimeout`), half pages, toggle,
delete and a separately focused list with type-select, whose keys Rex
does not publish; with the filter holding the keyboard, typing filters.

### 1.10 Colours of the text — seen

GoRex's sidebar text is fixed Apple greys (#f2f2f7, #aeaeb2, #8e8e93,
`style.go:87`); Rex's is the theme's content at three strengths (warm
#d5d2cd in charcoal-atelier). See 3.1.

## 2. Command palette and quick switcher

Mostly **inferred** pending shots. Seen in GoRex code:

- 2.1 Keys (`commands.go:642`): ↑/↓ and ⌃J/⌃K only, clamped. Rex's lists
  share `ListMotion` (1.9): Page Up/Down, Home/End, choose by ordinal
  (⌘1–9 **inferred**), choose last. **Fix (S4)**, same list keymap as the
  sidebar: done, see 1.9 "Settled".
- 2.2 Sections (Swift `CommandPaletteSection`): a heading with an icon or
  an activity ring (`HeadingIndicator`), a badge, a heading accessory
  button, a divider before it, pinned sections. GoRex: text headings
  (`commands.go:688`). Rows (Swift `CommandPaletteRowView`): a tab's block
  icons, working dots, a state view, an alternate hint while ⌥ is held
  (`showsAlternateHint`). GoRex: text, detail, state text, key chip.
- 2.3 Quick switcher (Swift `SessionPopupHeadingView`): a host heading
  with its symbol, its connection state, a progress indicator while
  connecting and a create-session button. GoRex: bold host text
  (`commands.go:688`).
- 2.4 Size: settled (S6, lane D, 5 Dec) from Rex's binary (otool
  disassembly; addresses in Rex 1.0.0's binary, sha256 dca54358…) and
  the user's shots 04-rex-palette.png and 04-rex-switcher.png (dark,
  1 px = 1 pt: the 250 pt sidebar is 250 px, the terminal's lines 18 px).
  GoRex now takes each, `TestPaletteGeometry`:
  - Width: the palette `page.preferredWidth ?? 330` (0x1001149d0,
    0x100114a0c; shot: 330 between the panel's light rims). The switcher
    520 (shot; not a literal in the binary, its page's preferredWidth).
  - Position: centred on the window (shots: centre 1022.5 of 2047, not
    the pane's); top `window maxY − 76` (`pinnedTopY`, 0x10011227c; shots:
    76).
  - Height: `listHeightLimit = clamp(window height − 76 − 40 − 40, 84,
    460)` (0x100112230–0x10011226c); the panel is the field's row (40) +
    mode bar + pinned rows + footer + the list, the list at most
    `listHeightLimit − (header − 40) − footer − pinned`, at least
    min(content, 84) (0x100114a14–0x100114a58): at most 500 (shot: 500).
  - Corner radius 16, continuous (`CommandPaletteBackgroundView`,
    0x1001227b0; shot: the curve ~17 px from the outer line).
  - Material: the panel's fill is the theme's surfaceRaised (shot #262626
    = charcoal-atelier's), as GoRex's `k.panel`; an outer dark line
    (#030303) and an inner light rim (#515151); GoRex keeps its 1 pt
    `stroke` border (inside the 500).
  - Field: frame (5, 5, width − 10, 30) (0x1001252b4 and its siblings);
    the query font 13 pt (0x1001233dc; shot: "Filter or create..." caps
    10 px); the magnifier 13 px, 10 in; the text 30 in; the fill white at
    0.1 over the panel (shot #3c3c3c; black at 0.05 in light is
    **inferred**); radius ~8 (shot); no rule under it (`headerBorder` is
    `PopoverBarBorderView`, shown when scrolled).
  - Header 40 (0x100127c58), mode bar 28 (0x100127c2c, 0x100125458;
    shot: segments 22 tall), footer 34 (0x100123134, 0x100127c9c; shot: a
    1 px rule then 33).
  - Rows 28 (0x100138098 in CommandPaletteListView, 0x1003551b0 in
    SessionPopupContentView; shots: 28 apart, no gap), 5 in from the
    panel's sides, radius ~8, the title 10 in, 13 pt (shot: "Rename
    Session" caps 10 px), regular weight by eye (**inferred**); the list's
    top padding 5 (shot: first row 45 under the panel's top); the
    switcher's host headings are 28 tall rows, a 6 pt gap before a later
    host, bottom padding 5 (shot: 336 = 40 + 28 + 5 + 28 + 6 × 28 + 6 +
    28 + 28 + 5).
  - Not applied: Rex's own session popup (`SessionPopup`, Change Session…
    without the switcher, anchored under the title) sizes itself from its
    title anchor: maximum height 360 under the anchor (0x10034701c, 4 pt
    below it) or 400 (0x10034dde8), a 194 at 0x10034f724 (likely its
    minimum width, **inferred**), radius 16 (0x10034ef90). GoRex's Change
    Session… stays centred, 520 wide as the switcher (**inferred**).
- 2.6 Seen in the shots: done (S6's rest, lane D, 5 Dec), measured in
  04-rex-palette.png and 04-rex-switcher.png (dark, Charcoal Atelier,
  1 px = 1 pt) and named from Rex's type metadata. Tests:
  `TestPaletteRowsLook`, `TestPaletteFooterLook`,
  `TestSwitcherSessionsLook`, `TestPaletteGroups`.
  - The palette with nothing typed lists its commands flat: no group
    headings, no glyph column (titles 15 in from the panel: row 5 + 10).
    Typing still groups (Tabs, Sessions, Commands), **inferred**: no shot
    with a query. Rex's empty order (Go to Session…, Go to Anything…,
    View Activity…, Rename Session, …, Show Previous Tab) is not GoRex's
    group order; GoRex keeps its own (**not done**: Rex's rule for it,
    recency or a fixed list, is unsettled).
  - Row colours are neutral, not the theme's (the sidebar's are the
    theme's): titles #f5f5f5, key hints and states #888888, the ›
    #686868 over #262626 (white at 0.95, 0.45, 0.3; light's black values
    **inferred**). Rex: `PopoverRowStyle.primaryColor/secondaryColor`.
  - The selected row (`PopoverRowVariant.accent`): #a74a2e = the theme's
    `accentSolid` #d65f3c × 0.78 per channel (black mixed in at 0.22,
    exact to the shot's pixel); its title white #ffffff, hints #e4c9c1
    (white 0.7) and › #f3e5e1 (white 0.9). GoRex's derived themes have no
    accentSolid and take the accent (**inferred**). `colors.rowSel`.
  - Key hints are plain 13 pt glyphs (shot: ⌘S ink 19 wide), no chip; a ›
    (chevron 10 tall, 11 from the row's end) on rows that open a page
    (`CommandPaletteItem.presentsPage`; GoRex's `pageActions`, Rename Tab
    left out as GoRex renames in the sidebar).
  - Footer: a rule of white 0.05 (#313131), "Change Keybinding" and
    "Action" 11 pt regular (ink 101 and 33 wide) in the theme's
    contentSecondary (#8e8c89), each key in a box 18 tall outlined in it
    at ~0.27 (#424241), radius ~4, 7 from its label, 14 between the two,
    the last 15 from the panel's edge.
  - Switcher mode bar (`CommandPaletteModeBar.Capsule`): capsules 22
    tall, 1 under the field's row, 5 in, 7 apart, titles 11 pt semibold
    9 in (Sessions/Blocks/Activity ink 48/36/41 wide), the chosen one
    white 0.14 (#454545) with #f5f5f5 text, the others #888888.
  - Host headings: the host's symbol 8 in (#707070), its name 12 pt
    medium #888888 at 33 in, and at the right the sidebar's New Session
    icon (`stack-plus`), 11 from the end; headings 28 tall.
  - Session rows: the name alone (GoRex's "N tabs" detail dropped), a
    state right-aligned 45 from the panel's right edge before a ✓
    column 20 wide (`keepsCheckmarkColumn`): working → the three working
    dots (the shot's ••• is `TabStatusIndicatorView`, its dots unevenly
    lit, not a menu: **corrected** from the first reading); blocked → a
    "Blocked" pill 16 tall, 11 pt, white 0.12 fill (#3f3f3f) and white
    0.72 text (#c8c8c8), radius ~5; others "Idle 3h" or "Done 1d", 12 pt
    #888888 (`TabActivityDetail.Kind`: working, blocked, failed,
    finished, idle; failed's look **inferred** as words). The current
    session's ✓ (`isCurrent`), white, 10 wide, 11 from the end. The
    switcher and Change Session… open on the current session's row
    (`CommandPalettePage.highlightsCurrentItem`). No footer.
  - Not settled: hovered rows (GoRex keeps its hover fill), the field's
    placeholder colour (#949494, neutral; GoRex's input draws its own),
    the pinned rows' look in Change Session… (Rex's is its own popup).
- 2.5 Done in S6 (lane D, 5 Dec), from metadata and strings, no shot yet:
  Change Session… as Rex's session switcher (`SessionPopup`): placeholder
  "Filter or create..." (str), sessions under a heading per host with its
  symbol and a create button ("Create a session on " str; shown always,
  **inferred**), New Session (named by the query, `Kind.newSession(name:)`)
  and Add Remote Host pinned below the list (`SessionPopupFooterView`);
  the New Quick Switcher's host headings the same. Tab rows show the tab's
  icon and working dots (`TabIcons`); every glyph sits in the icon's 20 pt
  column. The field's clear button (`onClearQuery`, xmark.circle.fill);
  Go to Anything's "Search sessions, tabs, and panes", "No Matching Panes"
  (str, PaneNavigator page) and the palette's "No Results" (str, placed by
  **inference**). Left for shots: sizes (2.4), the material and selected
  row (with S5's colours), section heading icons and rings, page titles
  of pushed pages, the switcher's empty, connecting and disconnected
  hosts' rows, the alternate (⌥) hint, footer hints per page. Sizes
  settled in 2.4, the rest the shots show in 2.6.

## 3. Colours and materials (everything)

### 3.1 Chrome colours are not the theme's — seen

Rex binds chrome to the theme's semantic roles (MS files use roles
`theme:canvas`, `theme:surface`, `theme:surfaceRaised`, `content`,
`contentSecondary`, `canvas`). GoRex's `colors` are fixed light and dark
sets with a pink-to-beige gradient window (`style.go:34`); Tint with
Theme only swaps the background for the terminal background
(`style.go:125`). GoRex already reads `themes.json` at run time
(`themes.go:70`).

**Fix (S5):** build `colors` from the chosen Rex theme's `semantic`:
canvas → window, surface → panes, surfaceRaised → selection/panels,
content/contentSecondary/contentTertiary → text, controlHover/
controlPressed → hover/pressed, accent → selection accents,
success/warning/danger → busy/attention/failed, stroke/strokeSubtle →
borders. Ghostty themes (no `semantic`) keep a derived set.

### 3.2 Interface Style has the wrong values — seen

Rex's `interfaceStyle` is `modern | system | useTheme | blendTheme`
(Swift `InterfaceStyle`, str "Select Interface Style"), each a
MaterialStyles file (Modern, System, UseTheme, BlendTheme; Sequoia too).
Glass or Classic is a separate `InterfaceSurfaceStyle` (key not found).
GoRex stores `glass | classic` under `interfaceStyle`
(`settings.go:98`, `looksettings.go:153`); spec 7 says "kept as Rex's
`interfaceStyle`", which is wrong. A Rex value (the user's is useTheme)
reads as Classic in GoRex.

**Fix (S5):** Interface Style with Rex's four values; read the matching
`MaterialStyles-*.json` at run time (never copied) per appearance,
active/inactive and density, for window, pane, activePane,
panesWithoutGlass, tabContainer, tabSelection, tabHover, floatingPane,
paneDividers; Glass/Classic as its own setting.

## 4. Areas not yet compared (need shots)

Tab bar (horizontal layout), pane headers and split dividers, active
pane, Activity in the sidebar, Find, notifications and banners, Settings
window, menus, menu bar icon and status menu, Dock menu, empty states,
onboarding, light appearance. Rex's metadata gives structure for some
(Settings: `SettingsCardGroupHeading`, `SettingsCarouselHeading`,
`ThemeCarouselSection`, `SettingsSidebarView`) but no sizes.

## Fix units

| Unit | Contents | Size | Basis |
|---|---|---|---|
| S1 Sidebar hierarchy | 1.1, 1.2: host heading, session label, tab rows on one edge, rhythm, no host chip or "Sessions" row | 1 day | seen; done (TestSidebarRows) |
| S2 Sidebar rows' look | 1.3–1.6: flat sidebar, capsule selection, 20 pt square icon, working dots (1.6 corrected) | ½ day | seen; done (TestSidebarRows) |
| S3 Title row and footer | 1.7, 1.8: Activity button up top, three-icon footer, expanding filter, host filter popover | 1 day | seen + inferred; done (TestTitleRowActivity, TestSidebarFooter, TestHostFilter) |
| S4 List keyboard | 1.9, 2.1: one list keymap for sidebar, palette, switcher | 1 day | inferred |
| S5 Theme chrome | 3.1, 3.2: semantic colours, Rex's interface styles and material files | 1 day | seen |
| S6 Palette and switcher look | 2.2–2.5 | ½–1 day | done (2.4, 2.5: TestPaletteGeometry, TestSessionSwitcherLook, TestPaletteTabRows, TestPaletteEmptyAndClear); 2.6 left |

Order: S1 and S2 first (what the user sees all day), S5 next (it changes
every colour S1/S2 use; S2's selection takes S5's material when it lands),
then S3, S4, S6.

## Screenshots that would settle the rest

Same theme, dark, 1:1, each Rex and GoRex:
1. A tab row hovered, and the `•••` menu open.
2. A collapsed session (how the fold shows).
3. The footer filter open with text, and the host filter popover.
4. Activity in the sidebar (by priority) and its eye badge.
5. Command palette with a query; quick switcher with two hosts.
6. Horizontal tab bar with three tabs; a split with the active pane.
7. The same sidebar in light appearance.
8. Settings: Interface page.
