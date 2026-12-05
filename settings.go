package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/egoist/mygo"

	"gorex/internal/rex"
)

// settings are the user's choices, kept in settings.json beside the
// server's state.
type settings struct {
	// Appearance is "light", "dark", or "" to follow the system.
	Appearance string  `json:"appearance,omitempty"`
	FontSize   float32 `json:"fontSize,omitempty"`
	// Shortcuts are those recorded with Change Shortcut….
	Shortcuts keyLayer `json:"shortcuts,omitzero"`
	// Muted are the tabs muted, by the server's window IDs, and Unread
	// the panes marked unread, by their blocks.
	// shortcut: entries of windows and blocks that closed stay; prune
	// them if the file grows noticeably.
	Muted  map[string]bool `json:"mutedTabs,omitempty"`
	Unread map[string]bool `json:"unreadPanes,omitempty"`
	// Seen is, by block, when the latest done or error record the user
	// saw was reported, so that a record seen stays seen after a restart,
	// as Rex's app keeps its receipts. The same shortcut as Muted's holds.
	Seen map[string]time.Time `json:"seenRecords,omitempty"`
	// StillBlockedTabs turns off Rex's Animate Blocked Tabs: blocked tabs'
	// icons pulse unless it is set.
	StillBlockedTabs bool `json:"stopAnimatingBlockedTabs,omitempty"`
	// TabStyle is the toolbar layout, by the names of Rex's: "horizontal"
	// puts the tabs on top, and "sidebar", or none, lists them in the
	// sidebar, Rex's default.
	TabStyle string `json:"tabStyle,omitempty"`
	// RecentPaths are the paths Insert Path typed, the latest first.
	RecentPaths []string `json:"recentPaths,omitempty"`
	// GlobalShortcuts are the keys of the global actions, by action, and
	// QuickSession the quick terminal's session.
	GlobalShortcuts map[string]string `json:"globalShortcuts,omitempty"`
	QuickSession    string            `json:"quickTerminalSession,omitempty"`
	// Windows are the app's windows as the next launch opens them again
	// (workspace.go).
	Windows []savedWindow `json:"windows,omitempty"`
	// The settings of the Settings window (settingsdefs.go), named after
	// the keys Rex's app keeps them under. A nil one is at its default,
	// on.
	NotificationPosition string                `json:"notificationPosition,omitempty"`
	StatusInTabs         *bool                 `json:"showsProgramStatusInTabs,omitempty"`
	IdleInActivity       *bool                 `json:"showsIdleProgramsInActivity,omitempty"`
	ActivityNotices      *bool                 `json:"showsProgramActivityNotifications,omitempty"`
	ActivityDockBadge    *bool                 `json:"showsProgramActivityDockBadge,omitempty"`
	ActivitySounds       *bool                 `json:"playsProgramActivitySounds,omitempty"`
	SoundVolume          *float64              `json:"programActivitySoundVolume,omitempty"`
	StatusPrefs          map[string]statusPref `json:"programActivityStatusPreferences,omitempty"`
	TerminalNotices      *bool                 `json:"allowsTerminalNotifications,omitempty"`
	ClientLabel          string                `json:"clientLabel,omitempty"`
	RemoteControl        *bool                 `json:"remoteControl,omitempty"`
	DeveloperMode        bool                  `json:"developerMode,omitempty"`
	// NewQuickSwitcher is Rex's experimental New Quick Switcher, off
	// unless set, as Rex reads it (boolForKey:, from its binary).
	NewQuickSwitcher bool `json:"usesNewQuickSwitcher,omitempty"`
	// The themes chosen for light and dark, by ID, Default when none, and
	// the custom themes (themes.go).
	LightThemeID string  `json:"lightThemeID,omitempty"`
	DarkThemeID  string  `json:"darkThemeID,omitempty"`
	CustomThemes []theme `json:"customThemes,omitempty"`
	// Use Extended Theme Palette, of each appearance.
	LightExtended bool `json:"lightUsesExtendedThemePalette,omitempty"`
	DarkExtended  bool `json:"darkUsesExtendedThemePalette,omitempty"`
	// The look of the window and its panes, and of its terminals
	// (looksettings.go): "" is a choice's default, nil a number's or a
	// toggle's. Those the binary of Rex's app names no key for (inferred
	// names) are marked so.
	TabBarEdge         string   `json:"tabBarEdge,omitempty"`      // "bottom" puts tabs on top below the panes
	SidebarPosition    string   `json:"sidebarPosition,omitempty"` // "right"
	ToolbarBehavior    string   `json:"toolbarBehavior,omitempty"`
	TintWithTheme      bool     `json:"tintsInterfaceWithTheme,omitempty"` // inferred
	TabsFill           bool     `json:"tabsFillAvailableSpace,omitempty"`
	TabIconColor       string   `json:"tabIconColorMode,omitempty"`
	ShellIconTheme     string   `json:"shellIconTheme,omitempty"`
	TabIconCount       *float64 `json:"tabIconCount,omitempty"`
	LastTab            string   `json:"lastTabClosing,omitempty"`     // inferred
	UndoLimit          *float64 `json:"undoCloseTimeLimit,omitempty"` // inferred, seconds
	PaneDensity        string   `json:"paneDensity,omitempty"`
	PaneHeaders        string   `json:"paneHeaderVisibility,omitempty"`
	SidebarTextSize    *float64 `json:"sidebarTextPointSize,omitempty"`
	KeepWindowWidth    *bool    `json:"preservesWindowWidthOnSidebarToggle,omitempty"`
	PaddingX           *float64 `json:"terminalPaddingX,omitempty"`
	PaddingY           *float64 `json:"terminalPaddingY,omitempty"`
	ActiveBorder       bool     `json:"showsActivePaneBorder,omitempty"`
	ActiveBorderColor  string   `json:"activePaneBorderColor,omitempty"`
	ActiveBorderAlpha  *float64 `json:"activePaneBorderOpacity,omitempty"`
	ActiveBorderMotion string   `json:"activePaneBorderTransition,omitempty"`
	InactiveContent    *float64 `json:"inactivePaneContentOpacity,omitempty"`
	InactiveSurface    *float64 `json:"inactivePaneSurfaceOpacity,omitempty"`
	Autobalance        bool     `json:"balancesSplitsOnCreation,omitempty"`
	FocusFollowsMouse  bool     `json:"focusFollowsMouse,omitempty"`
	MinimizedCorner    string   `json:"floatingTaskbarCorner,omitempty"`
	ListVimMotions     *bool    `json:"listSearchVimMotions,omitempty"`
	AnimationStyle     string   `json:"animationStyle,omitempty"`
	ShowWindowOnLaunch *bool    `json:"showsWindowOnLaunch,omitempty"`
	AppIconPlace       string   `json:"appIconVisibility,omitempty"`
	QuickHidesOnBlur   *bool    `json:"quickTerminalHidesOnFocusLoss,omitempty"`
	QuickDisplay       string   `json:"quickTerminalDisplay,omitempty"`
	QuickToolbar       string   `json:"quickTerminalToolbarBehavior,omitempty"`
	QuickPin           string   `json:"quickTerminalPin,omitempty"`
	QuickWidth         *float64 `json:"quickTerminalPinWidthPercent,omitempty"`
	QuickHeight        *float64 `json:"quickTerminalPinHeightPercent,omitempty"`
	QuickHidesInShares bool     `json:"quickTerminalHidesDuringScreenSharing,omitempty"`
	QuickStyle         string   `json:"quickTerminalStyle,omitempty"`
	QuickDensity       string   `json:"quickTerminalPaneDensity,omitempty"`
	FontName           string   `json:"terminalFontName,omitempty"`
	FontWeight         *float64 `json:"terminalFontWeight,omitempty"`
	LineHeight         *float64 `json:"terminalCellHeightPercent,omitempty"`
	Ligatures          *bool    `json:"terminalAllowsLigatures,omitempty"`
	FallbackFonts      string   `json:"terminalFallbackFontNames,omitempty"`
	CursorBlink        string   `json:"terminalCursorBlink,omitempty"` // inferred
	CursorStyle        string   `json:"terminalCursorStyle,omitempty"`
	CursorInterval     *float64 `json:"terminalCursorBlinkIntervalMilliseconds,omitempty"`
	CursorForced       bool     `json:"terminalCursorStyleForced,omitempty"`
	KeyHints           *bool    `json:"showsKeySequenceHints,omitempty"`
	OptionKey          string   `json:"terminalOptionKeyBehavior,omitempty"`
	SelectionFG        string   `json:"terminalSelectionForeground,omitempty"`
	SelectionBG        string   `json:"terminalSelectionBackground,omitempty"`
	CopyOnSelect       bool     `json:"terminalCopyOnSelect,omitempty"`
	CharSpacing        string   `json:"terminalCharacterSpacing,omitempty"`
	UsesBold           *bool    `json:"terminalUsesBoldFace,omitempty"`
	UsesItalic         *bool    `json:"terminalUsesItalicFace,omitempty"`
	TerminalAnchor     string   `json:"terminalGridAnchor,omitempty"` // Rex's experiments.terminalGridAnchor
	LinkApps           string   `json:"terminalCustomSchemeLinks,omitempty"`
	TrustedLinks       []string `json:"terminalTrustedLinkHandlers,omitempty"` // schemes; Rex keeps each one's app too
	CopyAnimation      *bool    `json:"terminalCopyAnimation,omitempty"`
	RoundedSelection   *bool    `json:"terminalSelectionRoundedCorners,omitempty"`
	ShowRecentPaths    *bool    `json:"insertPathShowsRecentPaths,omitempty"`
	GeneratedTitles    bool     `json:"prefersGeneratedTitles,omitempty"`
	StartupCommand     string   `json:"terminalStartupCommand,omitempty"`
}

// on is a setting that is on unless set off.
func on(b *bool) bool { return b == nil || *b }

const defaultFontSize = 11.6

var prefs settings

func settingsPath() string { return filepath.Join(rex.Dir(), "settings.json") }

// firstRun is set when the app starts with no settings file: it has
// never run with this data directory.
var firstRun bool

func loadSettings() {
	b, err := os.ReadFile(settingsPath())
	if err == nil {
		json.Unmarshal(b, &prefs)
	}
	firstRun = os.IsNotExist(err)
	settingsWritten.Store(modTime(settingsPath()))
	if prefs.FontSize < 6 || prefs.FontSize > 40 {
		prefs.FontSize = defaultFontSize
	}
	termFont = terminalFont()
	applyAppearance()
	dropBadThemes()
	applyThemes()
}

func saveSettings() {
	b, _ := json.MarshalIndent(prefs, "", "  ")
	os.MkdirAll(rex.Dir(), 0o700)
	os.WriteFile(settingsPath(), b, 0o600)
	settingsWritten.Store(modTime(settingsPath()))
}

// themeSource sets the app's theme; tests, which have no main loop to
// set it on, replace it.
var themeSource = mygo.Theme.SetSource

func applyAppearance() {
	switch prefs.Appearance {
	case "light":
		themeSource(mygo.ThemeLight)
	case "dark":
		themeSource(mygo.ThemeDark)
	default:
		themeSource(mygo.ThemeSystem)
	}
}

// tabsOnTop reports whether the toolbar layout puts the tabs on top.
func tabsOnTop() bool { return prefs.TabStyle == "horizontal" }

// toggleTabStyle switches every window between the two toolbar layouts,
// as client.tab_style.toggle does.
func (a *App) toggleTabStyle() {
	prefs.TabStyle = map[bool]string{true: "sidebar", false: "horizontal"}[tabsOnTop()]
	saveSettings()
	a.redraw()
}

func (a *App) setAppearance(v string) {
	prefs.Appearance = v
	applyAppearance()
	saveSettings()
}

// sizeFont makes the focused block's text a step larger or smaller, or
// with step 0 returns it to the Terminal Font Size setting: GoRex's
// client.font.* size a block, which the server holds, where Rex's size
// the whole client.
func (a *App) sizeFont(step float32) {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	size := 0.0
	if step != 0 {
		size = float64(min(max(t.Focus.font().Size+step, rex.MinFontSize), rex.MaxFontSize))
	}
	a.call("block.set_font_size", map[string]any{"block_id": t.Focus.Block, "size": size}, nil)
	a.sync()
}
