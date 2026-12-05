# Theme chrome (unit S5, lane B, 5 Dec)

The app's interface takes the chosen theme's colours through the
Interface Style's materials, as Rex's does (ui-audit.md 3.1, 3.2). Code:
`chrome.go` (the colours by role), `materials.go` (the styles'
materials), `style.go` (`colorsFor`, the `colors` the views paint with).

Tags as in ui-audit.md: **seen** in Rex's data, **inferred** from names
or fits.

## Interface Style: one key, two settings — seen

Rex keeps one key, `Workspace.interfaceStyle`, with four values (Swift
`InterfaceStyle`: modern, system, useTheme, blendTheme). Its Settings
page shows two controls for it: `interface.appearance.style` ("Chooses
Glass or Classic interface materials") and `interface.appearance.tint`
("Applies the selected theme's colors to interface surfaces"). Swift's
`InterfaceSurfaceStyle` (classic, glass) has no key of its own, and the
preferences have none for the tint. The four MaterialStyles files show
which is which: Modern and BlendTheme have glass, System and UseTheme do
not; UseTheme and BlendTheme have `"palette": "theme"`, Modern and System
`"palette": "macOS"`. So:

| interfaceStyle | Style | Tint with theme |
|---|---|---|
| modern | Glass | off |
| system | Classic | off |
| useTheme | Classic | on |
| blendTheme | Glass | on |

GoRex stored `glass`/`classic` under `interfaceStyle` and its own
`tintsInterfaceWithTheme`; both load as the value that keeps them, and
the next save drops `tintsInterfaceWithTheme` (`TestInterfaceStyleMigration`).
Rex's default is unpublished: GoRex's stays untinted Classic, `system`
(inferred).

## Materials — seen (structure), inferred (defaults)

Read at run time from
`Rex.app/Contents/Resources/RexApp_RexMacOS.bundle/Contents/Resources/MaterialStyles-<Style>.json`,
never copied. A document is `{dark|light}.{active|inactive}.{comfortable|compact}.<element>`;
an element (window, tabContainer, tabSelection, tabHover, pane,
activePane, floatingPane, panesWithoutGlass.*) has layers `backdrop`,
`fill`, `strokes[]`, `shadows[]`, `glass`, `rim`. A layer's colour is a
role, `theme:x` (the theme's), `macOS:x` (macOS's) or bare `x` (the
file's palette), with a fixed colour beside it whose alpha the role takes
(seen: UseTheme light's tabContainer is role `content` with
`#1f2328/0.05`); else the fixed colour. `geometry.opacity` scales it;
`blendMode` is normal, overlay, plusLighter, plusDarker or color.

GoRex draws (`lookOf`): the window's backdrop as the canvas; the
container's fill (translucent, as glass tints with it); a selected and a
hovered tab, backdrop then fill, flattened over the canvas with their
blend; the panes' backdrops and fills, the focused one's (`activePane`)
being the others' (`pane`) with its own changes merged in (seen: System's
activePane gives only `backdrop.geometry.opacity` 1 over pane's 0.5); the
first stroke of each pane as its edge. Inferred: a layer
with a colour and no `isEnabled` draws; the inactive window documents
and shadows, rims and glass parameters are not applied (GoRex's glass
stays MyGo's); Regular panes in a Glass style take `panesWithoutGlass`.

Check against shot 01 (seen): Use Theme dark, Charcoal Atelier: canvas
#161616 and the selected tab surfaceRaised #262626 under a 50% white
overlay = #393939, Rex's measured capsule (`TestThemeChrome`,
`TestRexMaterials`).

Without Rex, `fallbackLook` is GoRex's own: canvas the palette's; the
selection surfaceRaised, under the same overlay in the dark; hover and
container the text at 5%; panes the canvas, the focused one the surface,
edges the text at 7% and 10%. The macOS palette (`macOSSemantic`) is
GoRex's numbers for AppKit's window background, label and system colours.

## Interface colours of a theme

Rex's themes: the `semantic` colours of `themes.json` (Display P3),
read at run time. Every other theme (Ghostty's, custom, Default) derives
them from its background, text, cursor and colours 1–4. The derivation
was fitted on Rex's 41 themes, comparing each theme's source with its
`cssVariables` (the same colours in sRGB); in Oklab (L lightness):

| Role | Dark themes | Light themes |
|---|---|---|
| canvas | background | background |
| surface | L +0.018, chroma ×0.93 | toward Oklab (0.986, 0, −0.004): L 46%, a/b 20% |
| surfaceSubtle | L +0.030, chroma ×0.93 | L −0.030 |
| surfaceRaised | L +0.070, chroma ×0.93 | toward (0.991, 0, −0.003): L 55%, a/b 38% |
| content | text | text |
| contentSecondary | ΔL 0.443 toward the text | ΔL 0.445 |
| contentTertiary | ΔL 0.345 | ΔL 0.346 |
| stroke | ΔL 0.212 | ΔL 0.114 |
| strokeSubtle | ΔL 0.135 | ΔL 0.045 |
| control, controlHover, controlPressed | text at 2.1%, 4.4%, 8% | same |
| accent | cursor; colour 4 if the cursor is grey (chroma < 0.02) | same |
| danger, success, warning, info | colours 1, 2, 3, 4 | same |

"ΔL toward the text" is an Oklab mix of background and text at the
fraction that moves lightness by ΔL (so chroma mixes too). The accent and
states are moved away from the background (lighter in the dark, darker in
the light, chroma × (L/L₀)^0.3) until WCAG contrast reaches 4.5:1 against
surfaceRaised (dark) or surfaceSubtle (light): seen as contrast 4.90–5.05
against the background on every light theme moved, and Rex's untouched
colours above it. Fit: every role of the 39 non-Merino themes within 8 of
255 per channel (13 of 663 values beyond 3: controlPressed 6, the rest
strokes and text) (`TestDerivedChrome`). Merino Light and Dark are not
derived from their sources (their canvases differ from their
backgrounds); excluded. Control alphas vary 1.2–2.4%, 2.7–5.0%, 5.1–9.5% (Whitby Bay lowest)
across themes with something not fitted (inferred: a target lightness
step); GoRex uses their middles.

A theme source's colours beyond sRGB (its `displayP3`, e.g. Static
Noir's cursor) are kept in P3 by Rex's semantic colours; GoRex's
derivation works on the sRGB hex (as `readRexThemes`' shortcut).

## Where the colours go (`colorsFor`)

window canvas → `bg*`; panes → `card`, `cardFocused`, edges → `cardBorder*`;
content, contentSecondary, contentTertiary → `text`, `textMuted`,
`textFaint` (`iconMuted` the secondary); tab hover → `hover`,
controlPressed → `pressed`; container → `track`, selection → `tabActive`,
strokeSubtle → `trackBorder`, `tabSep`; success, warning, danger, accent,
contentTertiary → `busy`, `attention`, `failed`, `working`, `exited`;
surfaceRaised, stroke, accent 18% → `panel`, `panelBorder`, `panelSel`.
Shadows, tile rims and the modal backdrop stay GoRex's. The pink window
gradient is gone: no Rex style has it.

## Default themes — seen (light), inferred (dark)

Rex's Settings › Themes (rex-shots/02-b.png) lists Merino Light under
"Default" and not under "Built-in". Where Rex is installed, GoRex's
Default themes are Rex's `merino-light` and `merino-dark` from its
themes.json (read at run time), listed under Default only, with their
own semantic colours for the chrome; Merino Dark as the dark Default is
inferred (the shot's dark row is scrolled past it). Without Rex, Default
is GoRex's own pair (`TestRexDefaultThemes`).
