package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/egoist/mygo"

	"gorex/internal/rex"
)

// settings are the user's choices, kept as JSON in settings.json beside the
// server's state. The keys are those of Rex's preferences, and fields are
// written in the order declared here.
type settings struct {
	// Appearance is "light" or "dark", or "" to follow the system.
	Appearance string `json:"appearance,omitempty"`
	// FontSize is the terminal text size in points.
	FontSize float32 `json:"fontSize,omitempty"`
	// Shortcuts are the keys recorded with Change Shortcut…; omitzero leaves an empty layer out.
	Shortcuts keyLayer `json:"shortcuts,omitzero"`
	// Muted holds tabs by the server's window ID, Unread panes by block, and Seen,
	// by block, when the latest done or error record the user saw was
	// reported, so it stays seen across restarts.
	// shortcut: entries of closed windows and blocks are never pruned; prune
	// them if the file grows noticeably.
	Muted  map[string]bool      `json:"mutedTabs,omitempty"`
	Unread map[string]bool      `json:"unreadPanes,omitempty"`
	Seen   map[string]time.Time `json:"seenRecords,omitempty"`
	// StillBlockedTabs turns off Animate Blocked Tabs: blocked tabs' icons
	// pulse unless it is set.
	StillBlockedTabs bool `json:"stopAnimatingBlockedTabs,omitempty"`
	// TabStyle "horizontal" puts the tabs on top; "sidebar" or "" lists them
	// in the sidebar, Rex's default.
	TabStyle string `json:"tabStyle,omitempty"`
	// RecentPaths are the paths Insert Path typed, latest first.
	RecentPaths []string `json:"recentPaths,omitempty"`
	// GlobalShortcuts are the global actions' keys, by action; QuickSession
	// is the quick terminal's session.
	GlobalShortcuts map[string]string `json:"globalShortcuts,omitempty"`
	QuickSession    string            `json:"quickTerminalSession,omitempty"`
	// DisconnectedHosts are host IDs Disconnect Host… let go, which the app
	// does not connect to at launch.
	DisconnectedHosts []string `json:"disconnectedHosts,omitempty"`
	// ShownHosts are the host IDs the sidebar's host filter shows, this
	// machine's being "local". Nil shows every host and empty none, so it is
	// omitzero: an empty slice must stay in the file as [].
	ShownHosts  []string `json:"sidebarShownHostIDs,omitzero"`
	OnlineHosts bool     `json:"sidebarShowsOnlyOnlineHosts,omitempty"`
	// Windows are the app's windows as the next launch reopens them.
	Windows              []savedWindow `json:"windows,omitempty"`
	NotificationPosition string        `json:"notificationPosition,omitempty"`
	// The pointer settings from here on are nil for their default, which
	// for a *bool is on (read them with on).
	StatusInTabs      *bool                 `json:"showsProgramStatusInTabs,omitempty"`
	IdleInActivity    *bool                 `json:"showsIdleProgramsInActivity,omitempty"`
	ActivityNotices   *bool                 `json:"showsProgramActivityNotifications,omitempty"`
	ActivityDockBadge *bool                 `json:"showsProgramActivityDockBadge,omitempty"`
	ActivitySounds    *bool                 `json:"playsProgramActivitySounds,omitempty"`
	SoundVolume       *float64              `json:"programActivitySoundVolume,omitempty"`
	StatusPrefs       map[string]statusPref `json:"programActivityStatusPreferences,omitempty"`
	TerminalNotices   *bool                 `json:"allowsTerminalNotifications,omitempty"`
	ClientLabel       string                `json:"clientLabel,omitempty"`
	RemoteControl     *bool                 `json:"remoteControl,omitempty"`
	DeveloperMode     bool                  `json:"developerMode,omitempty"`
	TailnetOn         bool                  `json:"tailnetEnabled,omitempty"`
	TailnetHostname   string                `json:"tailnetHostname,omitempty"`
	TailnetMembers    bool                  `json:"tailnetAllowTailnetMembers,omitempty"`
	TailnetTags       []string              `json:"tailnetTags,omitempty"`
	TailnetControl    string                `json:"tailnetControlURL,omitempty"`
	// The Tailscale notices are on while nil.
	TailnetSignInNotices   *bool   `json:"tailscaleSignInNotifications,omitempty"`
	TailnetApprovalNotices *bool   `json:"tailscaleDeviceApprovalNotifications,omitempty"`
	TailnetFailureNotices  *bool   `json:"tailscaleFailureNotifications,omitempty"`
	TailnetRoute           bool    `json:"connectsThroughServerTailscale,omitempty"`
	NewQuickSwitcher       bool    `json:"usesNewQuickSwitcher,omitempty"`
	LightThemeID           string  `json:"lightThemeID,omitempty"`
	DarkThemeID            string  `json:"darkThemeID,omitempty"`
	CustomThemes           []theme `json:"customThemes,omitempty"`
	LightExtended          bool    `json:"lightUsesExtendedThemePalette,omitempty"`
	DarkExtended           bool    `json:"darkUsesExtendedThemePalette,omitempty"`
	// TabBarEdge "bottom" puts tabs on top below the panes instead;
	// SidebarPosition "right" moves the sidebar.
	TabBarEdge      string `json:"tabBarEdge,omitempty"`
	SidebarPosition string `json:"sidebarPosition,omitempty"`
	ToolbarBehavior string `json:"toolbarBehavior,omitempty"`
	// InterfaceStyle is Rex's "modern", "system", "useTheme" or "blendTheme";
	// LegacyTint is GoRex's older Tint with Theme, read only to migrate it.
	InterfaceStyle string `json:"interfaceStyle,omitempty"`
	LegacyTint     bool   `json:"tintsInterfaceWithTheme,omitempty"`
	PaneGlass      *bool  `json:"usesPaneGlass,omitempty"`
	// AdvancedAppearance, like TerminalAnchor, is one of Rex's experiments.*
	// settings.
	AdvancedAppearance bool     `json:"isAdvancedAppearanceEnabled,omitempty"`
	AdvancedLook       bool     `json:"usesAdvancedCustomization,omitempty"`
	WindowTransparency *float64 `json:"windowTransparencyPercent,omitempty"`
	InactiveSystemLook bool     `json:"usesInactiveWindowStyles,omitempty"`
	Specular           bool     `json:"showsSpecularHighlights,omitempty"`
	TabsFill           bool     `json:"tabsFillAvailableSpace,omitempty"`
	TabIconColor       string   `json:"tabIconColorMode,omitempty"`
	ShellIconTheme     string   `json:"shellIconTheme,omitempty"`
	TabIconCount       *float64 `json:"tabIconCount,omitempty"`
	// LastTab and CursorBlink have keys GoRex chose: Rex's binary names none.
	LastTab            string   `json:"lastTabClosing,omitempty"`
	CloseConfirm       string   `json:"closeConfirmationMode,omitempty"`
	UndoLimit          *float64 `json:"undoCloseSeconds,omitempty"`
	PaneDensity        string   `json:"paneDensity,omitempty"`
	PaneHeaders        string   `json:"paneHeaderVisibility,omitempty"`
	SidebarTextSize    *float64 `json:"sidebarTextPointSize,omitempty"`
	KeepWindowWidth    *bool    `json:"preservesWindowWidthOnSidebarToggle,omitempty"`
	PaddingX           *float64 `json:"terminalPaddingX,omitempty"`
	PaddingY           *float64 `json:"terminalPaddingY,omitempty"`
	PaddingColor       string   `json:"terminalPaddingColor,omitempty"`
	ProgramHeader      bool     `json:"tintsPanesWithProgramBackground,omitempty"`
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
	UsesGestures       *bool    `json:"usesGestures,omitempty"`
	SidebarSwipe       string   `json:"sidebarSwipe,omitempty"`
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
	QuickTransparency  *float64 `json:"quickTerminalTransparencyPercent,omitempty"`
	FontName           string   `json:"terminalFontName,omitempty"`
	FontWeight         *float64 `json:"terminalFontWeight,omitempty"`
	LineHeight         *float64 `json:"terminalCellHeightPercent,omitempty"`
	Ligatures          *bool    `json:"terminalAllowsLigatures,omitempty"`
	FallbackFonts      string   `json:"terminalFallbackFontNames,omitempty"`
	CursorBlink        string   `json:"terminalCursorBlink,omitempty"`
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
	FontStyle          string   `json:"terminalFontStyle,omitempty"`
	BoldFace           string   `json:"terminalBoldFaceStyle,omitempty"`
	ItalicFace         string   `json:"terminalItalicFaceStyle,omitempty"`
	BoldItalicFace     string   `json:"terminalBoldItalicFaceStyle,omitempty"`
	Synthesize         bool     `json:"terminalSynthesizesMissingStyles,omitempty"`
	FontSmoothing      bool     `json:"terminalFontSmoothing,omitempty"`
	TextContrast       bool     `json:"terminalImproveTextContrast,omitempty"`
	ThemePalette       bool     `json:"terminalUseThemePalette,omitempty"`
	DisplayP3          bool     `json:"terminalUsesDisplayP3,omitempty"`
	TerminalAnchor     string   `json:"terminalGridAnchor,omitempty"`
	LinkApps           string   `json:"terminalCustomSchemeLinks,omitempty"`
	// TrustedLinks holds link schemes; Rex also keeps each one's app.
	TrustedLinks     []string `json:"terminalTrustedLinkHandlers,omitempty"`
	CopyAnimation    *bool    `json:"terminalCopyAnimation,omitempty"`
	RoundedSelection *bool    `json:"terminalSelectionRoundedCorners,omitempty"`
	ShowRecentPaths  *bool    `json:"insertPathShowsRecentPaths,omitempty"`
	GeneratedTitles  bool     `json:"prefersGeneratedTitles,omitempty"`
	StartupCommand   string   `json:"terminalStartupCommand,omitempty"`
	SSHAgent         string   `json:"sshAgentChoice,omitempty"`
	SSHAgentPath     string   `json:"sshAgentCustomPath,omitempty"`
}

// on is a setting that is on unless set off.
func on(b *bool) bool { return b == nil || *b }

// defaultFontSize is the terminal text size, in points, with none set.
const defaultFontSize = 11.6

// prefs are the current settings of the whole process.
var prefs settings

// settingsPath is the settings file, in the data directory.
func settingsPath() string { return filepath.Join(rex.Dir(), "settings.json") }

// firstRun is set when the app starts with no settings file: it has
// never run with this data directory.
var firstRun bool

// loadSettings reads the settings file over prefs and applies what it
// says.
func loadSettings() {
	data, err := os.ReadFile(settingsPath())
	if err == nil {
		json.Unmarshal(data, &prefs)
	}
	firstRun = os.IsNotExist(err)
	migrateInterfaceStyle()
	settingsWritten.Store(modTime(settingsPath()))
	if prefs.FontSize < 6 || prefs.FontSize > 40 {
		prefs.FontSize = defaultFontSize
	}
	termFont = terminalFont()
	applyAppearance()
	dropBadThemes()
	applyThemes()
}

// saveSettings writes prefs to the settings file.
func saveSettings() {
	data, _ := json.MarshalIndent(prefs, "", "  ")
	os.MkdirAll(rex.Dir(), 0o700)
	os.WriteFile(settingsPath(), data, 0o600)
	// The watcher must not take the app's own write for someone else's.
	settingsWritten.Store(modTime(settingsPath()))
}

// themeSource sets the app's theme; tests, which have no main loop to
// set it on, replace it.
var themeSource = mygo.Theme.SetSource

// applyAppearance gives the app the light or dark look the settings ask
// for, or the system's.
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

// setAppearance sets and keeps the Appearance setting.
func (a *App) setAppearance(v string) {
	prefs.Appearance = v
	applyAppearance()
	saveSettings()
}

// sizeFont makes the whole client's terminal text a step larger or
// smaller, or with step 0 returns it to the default, as Rex's app does:
// through the Terminal Font Size setting.
func (a *App) sizeFont(step float32) {
	st := settingNamed("terminal.typography.size")
	size := float64(defaultFontSize)
	if step != 0 {
		size = min(max(float64(termFont.Size+step), st.lo), st.hi)
	}
	a.change(st, size)
	a.fontsChanged()
}
