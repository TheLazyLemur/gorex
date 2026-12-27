package main

import (
	"cmp"
	"fmt"
	"log"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/ui"
)

// The Interface, General and Terminal settings of unit 7.3: their keys,
// titles and values are Rex's, from its Mac Settings and Mac Actions
// pages; defaults Rex does not publish are GoRex's, inferred from its
// binary where it names them. A setting MyGo cannot do yet is listed,
// disabled, saying what MyGo lacks.

const (
	needsMaterials = "it needs MyGo to set the blur, saturation and brightness of the desktop behind a window, which only macOS's private window server calls do"
	needsShaders   = "it needs MyGo's terminal to draw shaders"
	needsSmooth    = "it needs MyGo's terminal to scroll and reflow by pixels"
	needsIcons     = "Rex's alternate app icons are its artwork"
)

// choiceOf reads and writes a choice kept in p, def when unset.
func choiceOf(p *string, def string) (func() any, func(*shared, any) error) {
	return func() any { return cmpOr(*p, def) }, func(_ *shared, v any) error {
		*p = v.(string)
		if *p == def {
			*p = ""
		}
		return nil
	}
}

// numberOf reads and writes a number kept in p, def when unset.
func numberOf(p **float64, def float64) (func() any, func(*shared, any) error) {
	return func() any { return num(*p, def) }, func(_ *shared, v any) error {
		f := v.(float64)
		*p = &f
		return nil
	}
}

// flagOf reads and writes a setting that is off unless set on.
func flagOf(p *bool) (func() any, func(*shared, any) error) {
	return func() any { return *p }, func(_ *shared, v any) error { *p = v.(bool); return nil }
}

// num is a number setting's value, def when unset.
func num(p *float64, def float64) float64 {
	if p == nil {
		return def
	}
	return *p
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// bind gives a setting its get and set.
func bind(st *setting, get func() any, set func(*shared, any) error) *setting {
	st.get, st.set = get, set
	return st
}

// then runs after a setting's set, as a change that needs more than its
// value kept.
func then(st *setting, after func(s *shared)) *setting {
	set := st.set
	st.set = func(s *shared, v any) error {
		err := set(s, v)
		after(s)
		return err
	}
	return st
}

// choice is a choice setting of Rex's, kept in p with default def.
func choice(page, section, title, key, act, help string, p *string, def string, values, labels []string) *setting {
	g, s := choiceOf(p, def)
	return bind(&setting{page: page, section: section, title: title, key: key, act: act, help: help, kind: choiceSetting, values: values, labels: labels}, g, s)
}

// number is a number setting of Rex's, kept in p.
func number(page, section, title, key, act, help string, p **float64, lo, hi, step, def float64) *setting {
	g, s := numberOf(p, def)
	return bind(&setting{page: page, section: section, title: title, key: key, act: act, help: help, kind: numberSetting, lo: lo, hi: hi, step: step, def: def}, g, s)
}

// toggle is a toggle setting kept in p, off unless set.
func toggle(page, section, title, key, act, help string, p *bool) *setting {
	g, s := flagOf(p)
	return bind(&setting{page: page, section: section, title: title, key: key, act: act, help: help}, g, s)
}

// toggleOn is a toggle setting kept in p, on unless set off.
func toggleOn(page, section, title, key, act, help string, p **bool) *setting {
	g, s := boolOf(p)
	return bind(&setting{page: page, section: section, title: title, key: key, act: act, help: help}, g, s)
}

// text is a setting of text kept in p, set from a field; with key, its
// action takes the text.
func text(page, section, title, key, act, help, placeholder string, p *string) *setting {
	st := &setting{page: page, section: section, title: title, key: key, act: act, help: help, kind: textSetting,
		get: func() any { return *p }, set: func(_ *shared, v any) error { *p = strings.TrimSpace(v.(string)); return nil }}
	if key == "" {
		st.kind = rowSetting
	}
	st.row = func(w *settingsWindow, c *ui.Context, k *colors) {
		v := *p
		if ui.TextInput(c, &v).Width(240).Placeholder(placeholder).Label(title).Changed() {
			w.apply(st, v)
		}
	}
	return st
}

var (
	showsLabels    = []string{"Always Show", "Show on Hover", "Hidden"}
	showsValues    = []string{"always_show", "on_hover", "hidden"}
	densityValues  = []string{"comfortable", "compact"}
	densityLabels  = []string{"Comfortable", "Compact"}
	cornerValues   = []string{"top_left", "top_right", "bottom_left", "bottom_right"}
	cornerLabels   = []string{"Top Left", "Top Right", "Bottom Left", "Bottom Right"}
	borderColours  = []string{"accent", "red", "blue", "green", "yellow", "cyan", "magenta", "text"}
	borderLabels   = []string{"Accent", "Red", "Blue", "Green", "Yellow", "Cyan", "Magenta", "Text"}
	selColourVals  = []string{"theme", "cell_foreground", "cell_background"}
	selColourLabel = []string{"Theme", "Cell Foreground", "Cell Background"}
)

// interfaceSettings are the Interface page's settings of unit 7.3, from
// its Appearance section's after Color scheme.
func interfaceSettings() []*setting {
	const pg = "interface"
	return slices.Concat(
		[]*setting{
			bind(&setting{page: pg, section: "Appearance", title: "Interface style", key: "interface.appearance.style", act: "Interface Style", kind: choiceSetting,
				help:   "Glass draws the sidebar, the tab bar and the panes in Liquid Glass over the window; Classic flat.",
				values: []string{"glass", "classic"}, labels: []string{"Glass", "Classic"}},
				func() any { return map[bool]string{true: "glass", false: "classic"}[glassStyle()] },
				func(_ *shared, v any) error { setInterfaceStyle(v == "glass", themedStyle()); return nil }),
			withShown(bind(&setting{page: pg, section: "Appearance", title: "Pane material", kind: choiceSetting,
				help:   "In the Glass style, panes of glass that blend the theme's background, or regular ones.",
				values: []string{"glass", "regular"}, labels: []string{"Glass", "Regular"}},
				func() any { return map[bool]string{true: "glass", false: "regular"}[on(prefs.PaneGlass)] },
				func(_ *shared, v any) error { b := v == "glass"; prefs.PaneGlass = &b; return nil }), glassStyle),
			bind(&setting{page: pg, section: "Appearance", title: "Tint with theme", key: "interface.appearance.tint", act: "Tint with Theme",
				help: "The window, the sidebar, the tabs and the text take the theme's colours; untinted, macOS's."},
				func() any { return themedStyle() }, func(_ *shared, v any) error { setInterfaceStyle(glassStyle(), v.(bool)); return nil }),
		},
		[]*setting{
			withShown(then(toggle(pg, "Advanced Customization", "Enable advanced customization", "", "",
				"Windows take the transparency and inactive appearance below in place of the built-in styles.", &prefs.AdvancedLook),
				func(s *shared) { s.windowVibrancy() }), func() bool { return prefs.AdvancedAppearance }),
			withShown(then(number(pg, "Override Window Appearance", "Window transparency", "", "",
				"How much the theme's colours over a window fade, in percent, the desktop showing through blurred.", &prefs.WindowTransparency, 0, 100, 5, 0),
				func(s *shared) { s.windowVibrancy() }), advancedLook),
		},
		shownWith(advancedLook, later(needsMaterials, pg, "Override Window Appearance", "Background blur", "Background saturation", "Background brightness")),
		[]*setting{
			withShown(toggle(pg, "Override Window Appearance", "Use system appearance when inactive", "", "",
				"A window without the focus draws opaque, as the built-in styles do.", &prefs.InactiveSystemLook), advancedLook),
		},
		[]*setting{
			withShown(toggle(pg, "Appearance Effects", "Specular highlights", "", "",
				"In the Glass style, the edges of the sidebar, the tab bar and the panes beside the focused pane catch its highlight's colour.", &prefs.Specular),
				func() bool { return prefs.AdvancedAppearance }),
		},
		[]*setting{
			bind(&setting{page: pg, section: "Toolbar", title: "Toolbar layout", key: "interface.toolbar.layout", act: "Toolbar Layout", kind: choiceSetting,
				help: "The tabs above or below the panes, or in a sidebar on the left or right.", values: []string{"above", "below", "left", "right"},
				labels: []string{"Above", "Below", "Left", "Right"}, windowOnly: []string{"below"}}, func() any { return toolbarLayout() }, setToolbarLayout),
			choice(pg, "Toolbar", "Toolbar behavior", "interface.toolbar.auto_hide_toolbar", "Toolbar Behavior",
				"Hidden, the tab bar, or the sidebar's top row, shows while the pointer is at the top of the window, or until Reveal Toolbar.",
				&prefs.ToolbarBehavior, "always_show", showsValues, showsLabels),
			choice(pg, "Tab icons", "Use color for tab icons", "interface.tabs.color", "Use Color for Tab Icons",
				"Which tabs' program icons keep their colours; the others are grey.", &prefs.TabIconColor, "always",
				[]string{"always", "active_panes", "active_tabs", "never"}, []string{"Always", "For Active Panes", "For Active Tabs", "Never"}),
			choice(pg, "Tab icons", "Shell icon theme", "interface.tabs.shell_icon_theme", "Shell Icon Theme",
				"How a shell's icon is coloured: GoRex's own, the theme's background and text, or the theme's blue.", &prefs.ShellIconTheme, "default",
				[]string{"default", "theme", "theme_accent"}, []string{"Default", "Theme", "Theme Accent"}),
			number(pg, "Tab icons", "Show tab icons", "interface.tabs.count", "Tab Icon Count",
				"How many pane icons a tab shows: up to three in the sidebar, five on top.", &prefs.TabIconCount, 0, 5, 1, 3),
			choice(pg, "Closing tabs", "Closing last tab", "interface.tab_closing.last_tab", "Closing Last Tab",
				"Closing a session's last tab, or its program ending, closes the session, or keeps it with no tabs.", &prefs.LastTab, "close_session",
				[]string{"close_session", "keep_session"}, []string{"Close Session", "Keep Session"}),
			toggle(pg, "Tab behavior", "Tabs fill available space", "interface.tab_behavior.fill", "Tabs Fill Available Space",
				"Tabs on top share the tab bar's width equally.", &prefs.TabsFill),
			choice(pg, "Panes", "Pane style", "interface.panes.density", "Pane Style",
				"Compact panes have smaller headers, corners and gaps.", &prefs.PaneDensity, "comfortable", densityValues, densityLabels),
			choice(pg, "Panes", "Pane header behavior", "interface.panes.headers", "Pane Header Behavior",
				"Hidden, a pane's header shows under the pointer or after Reveal Pane Header.", &prefs.PaneHeaders, "always_show", showsValues, showsLabels),
			number(pg, "Window", "Sidebar text size", "interface.window.sidebar_text_size", "Sidebar Text Size",
				"The size of the sidebar's session and tab names, in points.", &prefs.SidebarTextSize, 10, 18, 1, defaultSidebarText),
			toggleOn(pg, "Window", "Preserve width when resizing sidebar", "interface.window.window_width", "Preserve Width When Resizing Sidebar",
				"Showing or hiding the sidebar resizes the panes; off, the window grows or shrinks instead.", &prefs.KeepWindowWidth),
			withShown(choice(pg, "Window", "Use a gesture to toggle the sidebar", "interface.window.sidebar_swipe", "Sidebar Swipe Gesture",
				"With trackpad gestures on, two fingers swiping sideways show or hide the sidebar; with Swipe, hold ⌥ to scroll the content sideways instead.",
				&prefs.SidebarSwipe, "swipe", []string{"swipe", "option_swipe", "off"}, []string{"Swipe", "Option-Swipe", "Off"}),
				func() bool { return !tabsOnTop() }),
			choice(pg, "Closing", "Confirm before closing", "interface.undo_close.confirm", "Confirm Before Closing",
				"Automatic asks only while a program is working, waiting on you, or just finished.", &prefs.CloseConfirm, "automatic",
				[]string{"never", "automatic", "always"}, []string{"Never", "Automatic", "Always"}),
			// The choices are the seconds of a 16-number array in Rex's binary, 0 to 300;
			// their names, Rex's formatter's, are GoRex's.
			bind(&setting{page: pg, section: "Closing", title: "Time limit", key: "interface.undo_close.undo_close", act: "Undo Close Time", kind: choiceSetting,
				help:   "Closed programs keep running until the time is up, so Undo Close can bring them back. Off ends them at once.",
				values: []string{"0", "1", "2", "3", "5", "10", "15", "20", "30", "45", "60", "90", "120", "180", "240", "300"},
				labels: []string{"Off", "1 second", "2 seconds", "3 seconds", "5 seconds", "10 seconds", "15 seconds", "20 seconds", "30 seconds",
					"45 seconds", "1 minute", "1 minute 30 seconds", "2 minutes", "3 minutes", "4 minutes", "5 minutes"}},
				func() any { return strconv.Itoa(int(undoLimit() / time.Second)) },
				func(_ *shared, v any) error {
					n, err := strconv.ParseFloat(v.(string), 64) // one of values, which the action checks
					prefs.UndoLimit = &n
					return err
				}),
			number(pg, "Padding", "Padding X", "interface.pane_padding.horizontal", "Padding X",
				"The space left and right of terminal text, in points.", &prefs.PaddingX, 0, 40, 1, defaultPadX),
			number(pg, "Padding", "Padding Y", "interface.pane_padding.vertical", "Padding Y",
				"The space below terminal text, and above it while the pane's header is hidden, in points.", &prefs.PaddingY, 0, 40, 1, defaultPadY),
			choice(pg, "Padding", "Fill with program colors", "interface.pane_padding.color", "Fill Padding with Program Colors",
				"The padding takes the background a program paints its screen's edges with: a full-screen program's, any program's, or none.",
				&prefs.PaddingColor, "off", []string{"off", "automatic", "always"}, []string{"Off", "Automatic", "Always"}),
			withShown(toggle(pg, "Padding", "Include pane header", "interface.pane_padding.program_background", "Include Pane Header in Program Colors",
				"The pane's header takes the program's background too, while the padding does.", &prefs.ProgramHeader),
				func() bool { return prefs.PaddingColor != "" }),
			toggle(pg, "Active Pane", "Highlight active pane edges", "interface.active_panes.active_border", "Highlight Active Pane Edges",
				"The focused pane's edges are drawn in the highlight colour.", &prefs.ActiveBorder),
			choice(pg, "Active Pane", "Highlight color", "interface.active_panes.active_border_color", "Active Pane Highlight Color",
				"The accent, a colour of the theme, or its text colour.", &prefs.ActiveBorderColor, "accent", borderColours, borderLabels),
			number(pg, "Active Pane", "Highlight opacity", "interface.active_panes.active_border_opacity", "Active Pane Highlight Opacity",
				"How strongly the highlight draws, in percent.", &prefs.ActiveBorderAlpha, 10, 100, 10, 80),
			withLacks(choice(pg, "Active Pane", "Animate active pane highlight", "interface.active_panes.active_border_animation", "Animate Active Pane Highlight",
				"The highlight fades to the pane focused, or switches at once.", &prefs.ActiveBorderMotion, "fade",
				[]string{"fade", "move", "off"}, []string{"Fade", "Move", "Off"}), map[string]string{"move": "GoRex has no moving highlight yet"}),
			number(pg, "Inactive Panes", "Content opacity", "interface.inactive_panes.content_opacity", "Inactive Pane Content Opacity",
				"How opaque the text of panes without the focus draws, in percent.", &prefs.InactiveContent, 20, 100, 5, 100),
			number(pg, "Inactive Panes", "Surface opacity", "interface.inactive_panes.surface_opacity", "Inactive Pane Surface Opacity",
				"How strongly the card of panes without the focus draws, in percent.", &prefs.InactiveSurface, 0, 100, 5, 100),
			toggle(pg, "Splits & Focus", "Autobalance splits", "interface.splits_focus.autobalance", "Autobalance Splits",
				"Opening or closing a pane makes the tab's panes the same size.", &prefs.Autobalance),
			toggle(pg, "Splits & Focus", "Focus follows mouse", "interface.splits_focus.focus_follows_mouse", "Focus Follows Mouse",
				"The pane under the pointer takes the focus, without a click.", &prefs.FocusFollowsMouse),
			choice(pg, "Floating Windows", "Minimized floating windows", "", "",
				"The corner of the tab where minimized floating windows line up.", &prefs.MinimizedCorner, "bottom_right", cornerValues, cornerLabels),
			toggleOn(pg, "Keyboard and Trackpad", "Vim motions in list search fields", "", "",
				"⌃J and ⌃K move through the command palette's list; off, ⌃K deletes to the end of the line.", &prefs.ListVimMotions),
			toggleOn(pg, "Keyboard and Trackpad", "Use trackpad gestures", "interface.keyboard_trackpad.use_gestures", "Use Trackpad Gestures",
				"Spreading two fingers over a pane zooms it, pinching them restores it, and a swipe shows or hides the sidebar.", &prefs.UsesGestures),
			choice(pg, "Animation", "Animation style", "interface.animation.style", "Animation Style",
				"How fast panes, highlights and the sidebar change: quickly, slower, or at once.", &prefs.AnimationStyle, "snappy",
				[]string{"snappy", "natural", "off"}, []string{"Snappy", "Natural", "Off"}),
		},
	)
}

// quickSettings are the Interface page's Quick Terminal settings after its
// Shortcut.
func quickSettings() []*setting {
	const pg = "interface"
	place := func(st *setting) *setting { return then(st, func(s *shared) { s.placeQuick() }) }
	return []*setting{
		{page: pg, section: "Quick Terminal", title: "Host", later: phaseRemote},
		toggleOn(pg, "Quick Terminal", "Close when focus is lost", "", "", "The quick terminal hides once another window takes the focus.", &prefs.QuickHidesOnBlur),
		place(choice(pg, "Quick Terminal Window", "Open on", "", "", "The display the quick terminal opens on.", &prefs.QuickDisplay, "mouse",
			[]string{"mouse", "active_window", "menu_bar"}, []string{"Display with Mouse", "Display with Active Window", "Display with Menu Bar"})),
		choice(pg, "Quick Terminal Window", "Toolbar", "", "", "Its pane header always shows, under the pointer, or never.", &prefs.QuickToolbar, "always_show", showsValues, showsLabels),
		place(choice(pg, "Quick Terminal Window", "Pin to", "", "", "The edge of the display it opens against.", &prefs.QuickPin, "top",
			[]string{"top", "left", "right", "bottom"}, []string{"Top", "Left", "Right", "Bottom"})),
		place(number(pg, "Quick Terminal Window", "Width", "", "", "The share of the display's width it takes, in percent.", &prefs.QuickWidth, 20, 100, 5, 100)),
		place(number(pg, "Quick Terminal Window", "Height", "", "", "The share of the display's height it takes, in percent.", &prefs.QuickHeight, 20, 100, 5, 40)),
		then(toggle(pg, "Quick Terminal Window", "Hide during screen sharing", "", "", "Screen sharing, recordings and screenshots leave it out.", &prefs.QuickHidesInShares),
			func(s *shared) { s.placeQuick() }),
		choice(pg, "Quick Terminal Window", "Style", "", "", "Its panes as the workspace windows', or a pane style of its own.", &prefs.QuickStyle, "workspace",
			[]string{"workspace", "custom"}, []string{"Match Workspace", "Custom"}),
		withShown(choice(pg, "Quick Terminal Window", "Pane style", "", "", "The quick terminal's own pane style.", &prefs.QuickDensity, "comfortable", densityValues, densityLabels),
			func() bool { return prefs.QuickStyle == "custom" }),
		then(number(pg, "Quick Terminal Window", "Transparency", "", "", "How much the theme's colours over the quick terminal fade, in percent, the desktop showing through blurred.",
			&prefs.QuickTransparency, 0, 100, 5, 0), func(s *shared) { s.quickVibrancy() }),
	}
}

// generalSettings are the General page's App Icon and Startup settings.
func generalSettings() []*setting {
	const pg = "general"
	return []*setting{
		{page: pg, section: "App Icon", title: "App Icon", later: needsIcons},
		then(choice(pg, "App Icon", "Show app icon", "interface.app_icon.show_app_icon", "Show App Icon",
			"In the Dock and the menu bar, the Dock only, or the menu bar only while no window is open.", &prefs.AppIconPlace, "dock_and_menu_bar",
			[]string{"dock_and_menu_bar", "dock_only", "menu_bar_only"}, []string{"Dock and Menu Bar", "Dock Only", "Menu Bar Only"}),
			func(s *shared) { s.placeAppIcon() }),
		bind(&setting{page: pg, section: "Startup", title: "Open Rex at login", help: "GoRex opens when you log in."},
			func() any { return openAtLogin() || loginNeedsApproval() }, func(_ *shared, v any) error {
				if err := setOpenAtLogin(v.(bool)); err != nil && !loginNeedsApproval() {
					return err
				}
				return nil
			}),
		{page: pg, section: "Startup", title: "Needs approval", kind: rowSetting, shown: func() bool { return loginNeedsApproval() }, row: (*settingsWindow).loginItems,
			help: "macOS waits for you to allow GoRex in Login Items before it opens GoRex at login."},
		toggleOn(pg, "Startup", "Show a window when Rex opens", "interface.launch.show_window", "Show a Window When Rex Opens",
			"Launching opens the windows open when GoRex last quit; off, none until you ask.", &prefs.ShowWindowOnLaunch),
	}
}

// terminalSettings are the Terminal page's settings but Font size.
func terminalSettings() (typography, rest []*setting) {
	const pg = "terminal"
	fonts := func(st *setting) *setting { return then(st, func(s *shared) { s.fontsChanged() }) }
	selection := func(st *setting) *setting {
		return then(st, func(s *shared) { s.eachTerm(func(t *terminal.Terminal) { t.SetSelection(selectionOptions()) }) })
	}
	cursor := func(st *setting) *setting {
		return then(st, func(s *shared) { s.eachTerm(func(t *terminal.Terminal) { t.SetCursor(cursorOptions()) }) })
	}
	typography = []*setting{
		fonts(text(pg, "Typography", "Terminal font", "terminal.typography.font", "Terminal Font",
			"The family of terminal text; left empty, GoRex's JetBrains Mono.", "JetBrains Mono", &prefs.FontName)),
	}
	rest = slices.Concat(
		[]*setting{
			fonts(faceSetting("Typography", "Font style", "terminal.typography.style", "Terminal Font Style",
				"The face of the terminal font regular text draws in, such as Light or Book; Automatic, the one Font weight picks.", &prefs.FontStyle)),
			fonts(number(pg, "Typography", "Font weight", "", "", "How heavy terminal text is, of the weights its font has.", &prefs.FontWeight, 100, 900, 100, 400)),
			fonts(number(pg, "Typography", "Line height", "terminal.typography.line_height", "Line Height",
				"Space added between terminal lines, in percent of the font's own line height.", &prefs.LineHeight, -20, 100, 5, 0)),
			fonts(checked(text(pg, "Advanced Font Settings", "Character spacing", "terminal.advanced_fonts.character_spacing", "Character Spacing",
				"Widens or tightens terminal characters, in points (1, -0.5) or percent (10%).", "0", &prefs.CharSpacing), checkSpacing)),
			fonts(toggleOn(pg, "Advanced Font Settings", "Ligatures", "terminal.advanced_fonts.ligatures", "Ligatures",
				"Characters such as -> and != join into one symbol where the font has one.", &prefs.Ligatures)),
		},
		[]*setting{fonts(bind(&setting{page: pg, section: "Advanced Font Settings", title: "Render bold and italic", key: "terminal.advanced_fonts.bold_italic",
			act: "Render Bold and Italic", kind: choiceSetting, help: "Which of bold and italic text draws in its own face; the others draw regular.",
			values: boldItalicValues, labels: []string{"Both", "Bold Only", "Italic Only", "Neither"}}, getBoldItalic, setBoldItalic))},
		[]*setting{
			fonts(faceSetting("Advanced Font Settings", "Bold face", "", "", "The face of the terminal font bold text draws in; Automatic, the heaviest near bold.", &prefs.BoldFace)),
			fonts(faceSetting("Advanced Font Settings", "Italic face", "", "", "The face of the terminal font italic text draws in; Automatic, its italic.", &prefs.ItalicFace)),
			fonts(faceSetting("Advanced Font Settings", "Bold italic face", "", "", "The face of the terminal font bold italic text draws in.", &prefs.BoldItalicFace)),
			withShown(fonts(toggle(pg, "Advanced Font Settings", "Force bold and italic styles", "terminal.advanced_fonts.synthesize", "Force Bold and Italic Styles",
				"Bold and italic text the terminal font has no face for draws thicker and slanted.", &prefs.Synthesize)), lacksStyles),
		},
		[]*setting{
			fonts(toggle(pg, "Advanced Font Settings", "Font smoothing", "terminal.advanced_fonts.smoothing", "Font Smoothing",
				"Terminal text draws with macOS's font smoothing at its strongest, thicker, whatever the system's setting.", &prefs.FontSmoothing)),
			fonts(text(pg, "Advanced Font Settings", "Fallback fonts", "terminal.advanced_fonts.fallback_fonts", "Fallback Fonts",
				"Families, separated by commas, for characters the terminal font lacks, in order.", "SF Mono, Menlo", &prefs.FallbackFonts)),
		},
		[]*setting{
			textColours(toggle(pg, "Colors", "Improve text contrast", "terminal.colors.contrast", "Improve Text Contrast",
				"Text too close to its background's colour draws in black or white, whichever reads better; on too with the theme palette.", &prefs.TextContrast)),
			textColours(toggle(pg, "Colors", "Force theme palette for text", "terminal.colors.palette", "Force Theme Palette for Text",
				"Text programs colour in RGB or the 256 colours takes the nearest of the theme's 16, its contrast then improved.", &prefs.ThemePalette)),
		},
		[]*setting{
			then(toggle(pg, "Colors", "Use Display P3 color space", "terminal.colors.display_p3", "Use Display P3 Color Space",
				"The theme's colours and those programs give text are Display P3's, more saturated on a wide-gamut display, rather than sRGB's.", &prefs.DisplayP3),
				func(s *shared) { s.eachTerm(func(t *terminal.Terminal) { t.SetDisplayP3(prefs.DisplayP3) }) }),
		},
		[]*setting{
			cursor(choice(pg, "Cursor", "Blink speed", "terminal.cursor.blink", "Cursor Blink Speed",
				"How fast the cursor blinks: as the system's text cursor, at a speed, at Blink interval, or not at all.", &prefs.CursorBlink, "normal",
				[]string{"off", "system", "slow", "normal", "fast", "custom"}, []string{"Off", "System", "Slow", "Normal", "Fast", "Custom"})),
			withShown(cursor(number(pg, "Cursor", "Blink interval", "terminal.cursor.interval", "Cursor Blink Interval",
				"How long the cursor shows, and hides, as it blinks, in milliseconds.", &prefs.CursorInterval, 100, 2000, 50, blinkNormal)),
				func() bool { return prefs.CursorBlink == "custom" }),
			cursor(choice(pg, "Cursor", "Cursor style", "terminal.cursor.style", "Cursor Style",
				"The cursor's shape, until a program asks for another.", &prefs.CursorStyle, "block",
				[]string{"block", "bar", "underline"}, []string{"Block", "Bar", "Underline"})),
			cursor(toggle(pg, "Cursor", "Force style", "terminal.cursor.force", "Force Cursor Style",
				"The cursor keeps the shape above when a program asks for another.", &prefs.CursorForced)),
		},
		later(needsShaders, pg, "Cursor", "Cursor shaders", "Shader"),
		[]*setting{
			toggleOn(pg, "Keyboard", "Show key sequence hints", "terminal.keyboard.sequence_hints", "Show Key Sequence Hints",
				"After the first key of a sequence, the keys that can come next show with what they do.", &prefs.KeyHints),
			then(choice(pg, "Keyboard", "Option key", "terminal.keyboard.option", "Option Key",
				"Whether Option, or only its left or right key, is programs' Alt rather than typing special characters; Automatic, Alt with the US keyboard layouts.", &prefs.OptionKey, "automatic",
				[]string{"automatic", "composes_characters", "sends_alt", "left_sends_alt", "right_sends_alt"},
				[]string{"Automatic", "Composes Characters", "Sends Alt", "Left Sends Alt", "Right Sends Alt"}),
				func(s *shared) { s.eachTerm(func(t *terminal.Terminal) { t.SetOptionAsAlt(optionAsAlt()) }) }),
			{page: pg, section: "Scrolling", title: "Smooth scrolling", later: needsSmooth},
			{page: pg, section: "Resizing", title: "Smooth terminal resizing", later: needsSmooth},
			selection(toggle(pg, "Selection", "Copy on selection", "terminal.selection.copy_on_select", "Copy on Selection",
				"Text you select with the pointer is copied as you let go.", &prefs.CopyOnSelect)),
			selection(toggleOn(pg, "Selection", "Play animation on copy", "terminal.selection.play_animation_on_copy", "Play Animation on Copy",
				"A light crosses the selection as it is copied.", &prefs.CopyAnimation)),
			selection(choice(pg, "Selection", "Selection foreground", "terminal.selection.foreground", "Selection Foreground",
				"The colour of selected text: the theme's, or each cell's own text or background colour.", &prefs.SelectionFG, "theme", selColourVals, selColourLabel)),
			selection(choice(pg, "Selection", "Selection background", "terminal.selection.background", "Selection Background",
				"The colour behind selected text: the theme's, or each cell's own text or background colour.", &prefs.SelectionBG, "theme", selColourVals, selColourLabel)),
			selection(toggleOn(pg, "Selection", "Rounded corners", "terminal.selection.corners", "Rounded Selection Corners",
				"The selection's rows have rounded corners.", &prefs.RoundedSelection)),
			choice(pg, "Links", "Links that open apps", "terminal.links.custom_schemes", "Links That Open Apps",
				"Whether a link such as ssh:// that opens another app asks first, always opens or never does.", &prefs.LinkApps, "ask",
				[]string{"ask", "always", "never"}, []string{"Ask First", "Always Open", "Never Open"}),
			{page: pg, section: "Links", title: "Trusted links", kind: rowSetting, row: (*settingsWindow).trustedLinks,
				help: "The schemes Always Open trusted; their links open without asking while Links that open apps asks first."},
			toggleOn(pg, "Integrated Path Browser", "Show recently used paths", "terminal.path_browser.recent_paths", "Show Recently Used Paths",
				"Insert Path lists the paths chosen last first.", &prefs.ShowRecentPaths),
			toggle(pg, "Titles", "Prefer generated titles", "terminal.titles.prefer_generated", "Prefer Generated Titles",
				"Tabs and headers name the running program and its directory, not the titles programs set.", &prefs.GeneratedTitles),
			text(pg, "Shell", "Startup command", "terminal.shell.command", "Startup Command",
				"The program and arguments new panes run; left empty, your login shell.", "Login shell", &prefs.StartupCommand),
		},
	)
	return typography, rest
}

// faceSetting is a setting of a face of the terminal font, kept in p by
// its style name, "" for Automatic: the face weight and slant pick. With
// key, its action takes the name.
func faceSetting(section, title, key, act, help string, p *string) *setting {
	st := text("terminal", section, title, key, act, help, "Automatic", p)
	st.row = func(w *settingsWindow, c *ui.Context, k *colors) {
		names := []string{"Automatic"}
		for _, f := range ui.FontFaces(terminalFamily()) {
			names = append(names, f.Name)
		}
		sel := cmpOr(*p, "Automatic")
		if !slices.Contains(names, sel) {
			names = append(names, sel)
		}
		if ui.Select(c, &sel, names).Width(170).Label(title).Changed() {
			w.apply(st, strings.TrimPrefix(sel, "Automatic"))
		}
	}
	return st
}

// terminalFamily is the family of the terminal font, whose faces the
// face settings choose.
func terminalFamily() string {
	head, _, _ := strings.Cut(cmpOr(prefs.FontName, gorexFamily), ",")
	return strings.TrimSpace(head)
}

// lacksStyles reports whether the terminal font has no bold face or no
// italic one, as far as the system tells.
func lacksStyles() bool {
	faces := ui.FontFaces(terminalFamily())
	bold := slices.ContainsFunc(faces, func(f ui.FontFace) bool { return f.Weight >= 600 })
	italic := slices.ContainsFunc(faces, func(f ui.FontFace) bool { return f.Italic })
	return len(faces) > 0 && (!bold || !italic)
}

// programFill is the background a program paints its screen's edges
// with, which Fill with Program Colors gives a pane's padding: a
// full-screen program's with Automatic, any program's with Always.
func programFill(p *Pane) (ui.Color, bool) {
	if p.term == nil || prefs.PaddingColor == "" || prefs.PaddingColor == "automatic" && !p.term.AltScreen() {
		return ui.Color{}, false
	}
	return p.term.EdgeBackground()
}

// textColours gives every pane a setting's change of how text is
// coloured.
func textColours(st *setting) *setting {
	return then(st, func(s *shared) {
		s.eachTerm(func(t *terminal.Terminal) { t.SetTextColors(textContrast(), prefs.ThemePalette) })
	})
}

// termColour is a colour of the terminal's theme as a pane draws it:
// Display P3's with Use Display P3 color space, else sRGB's.
func termColour(hex string) ui.Color {
	c := ui.Hex(hex)
	if prefs.DisplayP3 {
		return ui.P3(c.R, c.G, c.B).Alpha(float32(c.A) / 255)
	}
	return c
}

// leastContrast is the contrast ratio Improve Text Contrast keeps text
// at, at least: GoRex's, WCAG's for large text, Rex's being unpublished.
const leastContrast = 3

// textContrast is the least contrast ratio text keeps with its
// background, as Improve Text Contrast and the theme palette ask; 0 for
// none.
func textContrast() float32 {
	if prefs.TextContrast || prefs.ThemePalette {
		return leastContrast
	}
	return 0
}

// anchorChanged puts every pane's text where Terminal Anchoring says.
func anchorChanged(s *shared) {
	s.eachTerm(func(t *terminal.Terminal) { t.SetAnchorBottom(prefs.TerminalAnchor == "bottom") })
}

// checked refuses a setting's values check finds wrong.
func checked(st *setting, check func(v any) error) *setting {
	set := st.set
	st.set = func(s *shared, v any) error {
		if err := check(v); err != nil {
			return err
		}
		return set(s, v)
	}
	return st
}

// checkSpacing checks Character Spacing: points, or percent.
func checkSpacing(v any) error {
	s, _ := strings.CutSuffix(strings.TrimSpace(v.(string)), "%")
	if _, err := strconv.ParseFloat(strings.TrimSpace(s), 64); s != "" && err != nil {
		return fmt.Errorf("%q is neither points nor percent", v)
	}
	return nil
}

// boldItalicValues are Render Bold and Italic's, kept as Rex's
// terminalUsesBoldFace and terminalUsesItalicFace.
var boldItalicValues = []string{"both", "bold_only", "italic_only", "neither"}

func getBoldItalic() any {
	return boldItalicValues[map[bool]int{true: 0, false: 2}[on(prefs.UsesBold)]+map[bool]int{true: 0, false: 1}[on(prefs.UsesItalic)]]
}

func setBoldItalic(_ *shared, v any) error {
	i := slices.Index(boldItalicValues, v.(string))
	bold, italic := i&2 == 0, i&1 == 0
	prefs.UsesBold, prefs.UsesItalic = &bold, &italic
	return nil
}

// withLacks marks values of a choice GoRex has not, saying why.
func withLacks(st *setting, lacks map[string]string) *setting {
	st.lacks = lacks
	return st
}

// withShown shows a setting only while shown says.
func withShown(st *setting, shown func() bool) *setting {
	st.shown = shown
	return st
}

// shownWith shows settings only while shown says so.
func shownWith(shown func() bool, ss []*setting) []*setting {
	for _, st := range ss {
		st.shown = shown
	}
	return ss
}

// toolbarLayout is where the toolbar and its tabs are.
func toolbarLayout() string {
	switch {
	case tabsOnTop() && prefs.TabBarEdge == "bottom":
		return "below"
	case tabsOnTop():
		return "above"
	case prefs.SidebarPosition == "right":
		return "right"
	}
	return "left"
}

func setToolbarLayout(_ *shared, v any) error {
	l := v.(string)
	prefs.TabStyle = map[bool]string{true: "horizontal", false: "sidebar"}[l == "above" || l == "below"]
	prefs.TabBarEdge = map[bool]string{true: "bottom"}[l == "below"]
	prefs.SidebarPosition = map[bool]string{true: "right"}[l == "right"]
	return nil
}

// Defaults of numbers GoRex had before they were settings.
const (
	defaultSidebarText = 13
	defaultPadX        = 5
	defaultPadY        = 6
)

// compact reports whether a window's panes are compact: the quick
// terminal's by its own style when it has one.
func (a *App) compact() bool {
	if a.quick && prefs.QuickStyle == "custom" {
		return prefs.QuickDensity == "compact"
	}
	return prefs.PaneDensity == "compact"
}

// paneGap is the gap between panes and around them, and the panes'
// corners and headers, as the pane style has them.
func (a *App) paneGap() float32 { return map[bool]float32{false: gap, true: 4}[a.compact()] }

func (a *App) cardRadius() float32 { return map[bool]float32{false: cardR, true: 8}[a.compact()] }

func (a *App) headerHeight() float32 { return map[bool]float32{false: headerH, true: 26}[a.compact()] }

// headerShown reports whether a pane's header always shows, as Pane
// Header Behavior says, and whether it shows now: under the pointer, or
// the focused pane's while revealed. The quick terminal's are as its
// Toolbar says.
func (a *App) headerShown(hovered, focused bool) (always, now bool) {
	mode := prefs.PaneHeaders
	if a.quick {
		mode = prefs.QuickToolbar
	}
	revealed := focused && time.Now().Before(a.headerRevealed)
	switch mode {
	case "on_hover":
		return false, hovered || revealed
	case "hidden":
		return false, revealed
	}
	return true, true
}

// toolbarShown reports whether the tab bar, or the sidebar's top row,
// shows: as Toolbar Behavior says, while the pointer is at the top of the
// window or for a while after Reveal Toolbar when it hides.
func (a *App) toolbarShown(pointerAtTop bool) bool {
	switch prefs.ToolbarBehavior {
	case "on_hover":
		return pointerAtTop || time.Now().Before(a.toolbarRevealed)
	case "hidden":
		return time.Now().Before(a.toolbarRevealed)
	}
	return true
}

// revealFor is how long Reveal Toolbar and Reveal Pane Header show what
// they reveal: "a few seconds", as Rex's say.
const revealFor = 3 * time.Second

// revealToolbar shows a hidden toolbar for a few seconds, as Reveal
// Toolbar does.
func (a *App) revealToolbar() {
	a.toolbarRevealed = time.Now().Add(revealFor)
	a.wakeAt(a.toolbarRevealed)
}

// revealPaneHeader shows the focused pane's hidden header for a few
// seconds, as Reveal Pane Header does.
func (a *App) revealPaneHeader() {
	a.headerRevealed = time.Now().Add(revealFor)
	a.wakeAt(a.headerRevealed)
}

// wakeAt draws the window again at t, for what shows until then.
func (a *App) wakeAt(t time.Time) {
	time.AfterFunc(time.Until(t)+10*time.Millisecond, func() { a.update(func() {}) })
}

// motion is how long a change animates for under Animation Style: as
// GoRex had it when snappy, longer when natural, not at all when off.
func motion(d time.Duration) time.Duration {
	switch prefs.AnimationStyle {
	case "natural":
		return d * 2
	case "off":
		return 0
	}
	return d
}

// highlight is the colour of the focused pane's edges, or none.
func (a *App) highlight(k *colors) (ui.Color, bool) {
	if !prefs.ActiveBorder {
		return ui.Color{}, false
	}
	th := themeOf(a.dark)
	i := slices.Index(borderColours, cmpOr(prefs.ActiveBorderColor, "accent"))
	var col ui.Color
	switch {
	case i == 0:
		col = k.working
	case i == len(borderColours)-1:
		col = ui.Hex(th.Foreground)
	default:
		// red, blue, green, yellow, cyan and magenta: their ANSI colours.
		col = ui.Hex(th.ANSI[[]int{1, 4, 2, 3, 6, 5}[i-1]])
	}
	return col.Alpha(float32(num(prefs.ActiveBorderAlpha, 80) / 100)), true
}

// fontsChanged gives every pane's terminal the font the settings make.
func (s *shared) fontsChanged() {
	termFont = terminalFont()
	s.eachWindow(func(a *App) {
		for _, t := range a.tabs {
			for _, p := range t.panes() {
				if p.term != nil {
					p.term.SetFont(termFont)
				}
			}
		}
	})
}

// gorexFamily is the terminal's family when Terminal font names none,
// the fallbacks after it.
const gorexFamily = "JetBrains Mono, SF Mono, Menlo, " + iconFamily + ", monospace"

// terminalFont is the terminals' font as the settings make it.
func terminalFont() terminal.Font {
	family := gorexFamily
	if prefs.FontName != "" {
		family = prefs.FontName + ", " + gorexFamily
	}
	if prefs.FallbackFonts != "" {
		// The fallbacks before GoRex's own, after the font chosen.
		head, tail, _ := strings.Cut(family, ", ")
		family = head + ", " + prefs.FallbackFonts + ", " + tail
	}
	f := terminal.Font{Family: family, Size: prefs.FontSize, Weight: int(num(prefs.FontWeight, 400)), LineHeight: float32(1 + num(prefs.LineHeight, 0)/100),
		Spacing: prefs.CharSpacing, RegularBold: !on(prefs.UsesBold), RegularItalic: !on(prefs.UsesItalic),
		Thicken: prefs.FontSmoothing, Face: prefs.FontStyle, BoldFace: prefs.BoldFace, ItalicFace: prefs.ItalicFace, BoldItalicFace: prefs.BoldItalicFace, Synthesize: prefs.Synthesize}
	if !on(prefs.Ligatures) {
		f.Features = []string{"-calt", "-liga"}
	}
	return f
}

// The cursor's blink intervals of Blink Speed, inferred: Rex publishes
// none. Normal is Ghostty's.
const (
	blinkSlow   = 1000
	blinkNormal = 600
	blinkFast   = 300
)

// cursorOptions are the cursor's shape, blinking, blink interval and
// whether its shape is forced, as the settings have them.
func cursorOptions() (terminal.CursorStyle, bool, time.Duration, bool) {
	style := map[string]terminal.CursorStyle{"bar": terminal.CursorBar, "underline": terminal.CursorUnderline}[prefs.CursorStyle]
	ms := map[string]float64{"slow": blinkSlow, "fast": blinkFast, "custom": num(prefs.CursorInterval, blinkNormal), "system": systemBlink()}[prefs.CursorBlink]
	return style, prefs.CursorBlink == "off", time.Duration(cmp.Or(ms, blinkNormal)) * time.Millisecond, prefs.CursorForced
}

// systemBlink is how long the system's text cursor shows as it blinks,
// in milliseconds: macOS's NSTextInsertionPointBlinkPeriodOn when set,
// else Normal's.
// shortcut: read on macOS only, from defaults; ask MyGo for the
// platform's caret blink time when Windows and Linux need it.
var systemBlink = sync.OnceValue(func() float64 {
	if runtime.GOOS != "darwin" {
		return blinkNormal
	}
	out, err := exec.Command("/usr/bin/defaults", "read", "-g", "NSTextInsertionPointBlinkPeriodOn").Output()
	ms, perr := strconv.ParseFloat(strings.TrimSpace(string(out)), 64)
	if err != nil || perr != nil || ms <= 0 {
		return blinkNormal
	}
	return ms
})

// selectionOptions are how selecting behaves and looks, as the settings
// have it. Play Animation on Copy and Rounded Corners are on by default,
// inferred: Rex does not publish its defaults.
func selectionOptions() terminal.Selection {
	from := map[string]terminal.SelectionColor{"cell_foreground": terminal.CellForeground, "cell_background": terminal.CellBackground}
	return terminal.Selection{Copy: prefs.CopyOnSelect, Shine: on(prefs.CopyAnimation), Rounded: on(prefs.RoundedSelection),
		Foreground: from[prefs.SelectionFG], Background: from[prefs.SelectionBG]}
}

// optionAsAlt is which Option keys are programs' Alt.
func optionAsAlt() terminal.OptionAsAlt {
	if prefs.OptionKey == "" && slices.Contains(altLayouts, keyLayout) {
		return terminal.OptionAlt
	}
	return map[string]terminal.OptionAsAlt{"sends_alt": terminal.OptionAlt, "left_sends_alt": terminal.OptionLeftAlt,
		"right_sends_alt": terminal.OptionRightAlt}[prefs.OptionKey]
}

// altLayouts are the keyboard layouts whose Option Option Key's Automatic
// makes programs' Alt, as Rex's binary names them beside "Automatic (by
// keyboard layout)" (inferred); with the others, Option types their
// characters.
var altLayouts = []string{"com.apple.keylayout.US", "com.apple.keylayout.USInternational"}

// keyLayout is the keyboard input source in use, as a window last saw it.
var keyLayout string

// followLayout gives every pane the Option keys Automatic picks for the
// keyboard layout in use, when it changed.
func (a *App) followLayout() {
	if src := a.services.InputSource(); src != keyLayout {
		keyLayout = src
		a.eachTerm(func(t *terminal.Terminal) { t.SetOptionAsAlt(optionAsAlt()) })
	}
}

// eachTerm runs fn on every pane's terminal.
func (s *shared) eachTerm(fn func(t *terminal.Terminal)) {
	s.eachWindow(func(a *App) {
		for _, t := range a.tabs {
			for _, p := range t.panes() {
				if p.term != nil {
					fn(p.term)
				}
			}
		}
	})
}

// openAtLogin and setOpenAtLogin read and set whether the app opens at
// login, loginNeedsApproval whether macOS waits for the user to allow
// it, and openLoginItems opens System Settings' Login Items; tests, which
// must not register a login item, replace them.
var (
	openAtLogin        = func() bool { return mygo.App.IsReady() && mygo.App.OpenAtLogin() }
	setOpenAtLogin     = func(v bool) error { return mygo.App.SetOpenAtLogin(v) }
	loginNeedsApproval = func() bool { return mygo.App.IsReady() && mygo.App.OpenAtLoginNeedsApproval() }
	openLoginItems     = func() error {
		return mygo.Shell.OpenExternal("x-apple.systempreferences:com.apple.LoginItems-Settings.extension")
	}
)

// loginItems is the row saying Open Rex at login waits for approval, with
// the button that opens Login Items.
func (w *settingsWindow) loginItems(c *ui.Context, k *colors) {
	if ui.Button(c, "Open Login Items").Clicked() {
		if err := openLoginItems(); err != nil {
			w.err = "Open Login Items: " + err.Error()
		}
	}
}

// commandWords splits a command line into its words as a POSIX shell
// would, for quotes and backslashes only: no variables, globs or
// operators.
func commandWords(line string) ([]string, error) {
	var words []string
	var w strings.Builder
	in, quote, escaped := false, rune(0), false
	for _, r := range line {
		switch {
		case escaped:
			w.WriteRune(r)
			escaped = false
		case quote == '\'' && r != '\'', quote == '"' && r != '"' && r != '\\':
			w.WriteRune(r)
		case r == '\\' && quote != '\'':
			escaped, in = true, true
		case r == '\'' || r == '"':
			quote = map[bool]rune{true: 0, false: r}[quote == r]
			in = true
		case r == ' ' || r == '\t' || r == '\n':
			if in {
				words = append(words, w.String())
				w.Reset()
			}
			in = false
		default:
			w.WriteRune(r)
			in = true
		}
	}
	if quote != 0 || escaped {
		return nil, fmt.Errorf("%q has a quote or backslash that does not end", line)
	}
	if in {
		words = append(words, w.String())
	}
	return words, nil
}

// startupCommand is the program and arguments new panes run, as Startup
// Command names them, run by the user's shell after its startup files;
// none for the shell itself, as when the command does not parse.
func startupCommand() []string {
	words, err := commandWords(prefs.StartupCommand)
	if err != nil {
		log.Printf("Startup Command: %v", err)
		return nil
	}
	return words
}

// sideName is the size of the sidebar's session names, as Sidebar Text
// Size says.
func sideName() float32 { return float32(num(prefs.SidebarTextSize, defaultSidebarText)) }
