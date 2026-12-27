package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

func init() { themeSource = func(mygo.ThemeSource) {} }

// keepPrefs gives the test settings of its own, the defaults, put back
// as it ends.
func keepPrefs(t *testing.T) {
	t.Helper()
	saved, font := prefs, termFont
	prefs = settings{FontSize: defaultFontSize}
	termFont = terminalFont()
	t.Cleanup(func() {
		prefs, termFont = saved, font
		applyAppearance()
	})
}

// openSettings opens Settings in the app and a tester on its view.
func openSettings(t *testing.T, a *App) *ui.Tester {
	t.Helper()
	run(a, "client.settings", nil)
	t.Cleanup(func() { a.settings = nil })
	return ui.NewTester(a.settings.view, 860, 640)
}

// TestSettingsSearch checks that Settings lists Rex's pages in Rex's
// order, and that ⌘F searches every page, showing where each setting
// found is, and that a setting GoRex lacks names what brings it.
func TestSettingsSearch(t *testing.T) {
	// given
	// ... Settings open
	keepPrefs(t)
	a, _ := newTestApp(t)
	st := openSettings(t, a)
	st.Frame()

	// when
	// ... ⌘F, then "font" typed
	st.Key(ui.Cmd, ui.KeyF)
	st.Frame()
	st.Type("font")
	st.Frame()

	// then
	// ... the pages are Rex's, and Terminal's Typography holds Font size and its Advanced Font Settings Ligatures and Font smoothing
	var titles []string
	for _, p := range settingsPages {
		titles = append(titles, p.title)
	}
	pages := slices.DeleteFunc(st.Texts(), func(s string) bool { return !slices.Contains(titles, s) })
	want := []string{"Server", "General", "Remote Hosts", "Interface", "Themes", "Terminal", "Shortcuts", "Integrations", "Notifications", "Developer"}
	if !slices.Equal(pages, want) || !shows(st, "Terminal › Typography") || !shows(st, "Font size") || !shows(st, "Ligatures") ||
		!shows(st, "Font smoothing") || shows(st, "Badge Dock icon") {
		t.Errorf("query %q; pages %q; texts %q", a.settings.query, pages, st.Texts())
	}
}

// TestCopyConfigFilePath checks that Copy Config File Path copies where
// the configuration file is, and says so.
func TestCopyConfigFilePath(t *testing.T) {
	// given
	// ... the app, its configuration file the test's
	a, tt := newTestApp(t)

	// when
	// ... Copy Config File Path runs
	run(a, "client.config.copy_path", nil)

	// then
	// ... the file's path is on the clipboard, and a notice says so
	if got := tt.Clipboard(); got != os.Getenv("REX_CONFIG") || a.notice == nil || a.notice.title != "Copied config file path" {
		t.Errorf("copied %q, notice %+v", got, a.notice)
	}
}

// TestSettingActions checks that client.setting.* take Rex's arguments
// for each kind of setting, and keep the setting in settings.json under
// Rex's own name for it.
func TestSettingActions(t *testing.T) {
	// given
	// ... the app with the default settings
	keepPrefs(t)
	a, _ := newTestApp(t)
	cases := []struct {
		action string
		args   map[string]any
		got    func() any
		want   any
		key    string
	}{
		{"notifications.activity.dock_badge", nil, func() any { return on(prefs.ActivityDockBadge) }, false, "showsProgramActivityDockBadge"},
		{"notifications.activity.dock_badge", map[string]any{"value": true}, func() any { return on(prefs.ActivityDockBadge) }, true, "showsProgramActivityDockBadge"},
		{"notifications.overview.position", nil, func() any { return noticePosition() }, "top_right", "notificationPosition"},
		{"notifications.overview.position", map[string]any{"value": "bottom_left"}, func() any { return noticePosition() }, "bottom_left", "notificationPosition"},
		{"notifications.activity.status_blocked", map[string]any{"notifications": false}, func() any { return statusOf("blocked") },
			statusPref{Enabled: true, Tabs: true, DockBadge: true, Sound: true, SoundName: "attention"}, "programActivityStatusPreferences"},
		{"notifications.activity.status_working", nil, func() any { return statusOf("working").Enabled }, false, "programActivityStatusPreferences"},
		{"terminal.typography.size", map[string]any{"increase": float64(2)}, func() any { return prefs.FontSize }, float32(defaultFontSize + 2), "fontSize"},
		{"terminal.typography.size", map[string]any{"reset": true, "decrease": float64(100)}, func() any { return prefs.FontSize }, float32(6), "fontSize"},
		{"interface.toolbar.layout", nil, func() any { return toolbarLayout() }, "right", "sidebarPosition"},
		{"interface.toolbar.layout", map[string]any{"value": "above"}, func() any { return toolbarLayout() }, "above", "tabStyle"},
		{"interface.toolbar.auto_hide_toolbar", map[string]any{"value": "hidden"}, func() any { return prefs.ToolbarBehavior }, "hidden", "toolbarBehavior"},
		{"interface.tab_closing.last_tab", nil, func() any { return prefs.LastTab }, "keep_session", "lastTabClosing"},
		{"interface.panes.headers", nil, func() any { return prefs.PaneHeaders }, "on_hover", "paneHeaderVisibility"},
		{"interface.undo_close.confirm", nil, func() any { return prefs.CloseConfirm }, "always", "closeConfirmationMode"},
		{"interface.undo_close.confirm", nil, func() any { return prefs.CloseConfirm }, "never", "closeConfirmationMode"},
		{"interface.undo_close.undo_close", map[string]any{"value": "300"}, func() any { return undoLimit() }, 5 * time.Minute, "undoCloseSeconds"},
		{"interface.pane_padding.horizontal", map[string]any{"increase": float64(2)}, func() any { return num(prefs.PaddingX, 0) }, float64(defaultPadX + 2), "terminalPaddingX"},
		{"terminal.typography.line_height", map[string]any{"value": float64(10)}, func() any { return termFont.LineHeight }, float32(1.1), "terminalCellHeightPercent"},
		{"terminal.shell.command", map[string]any{"value": "htop -d 10"}, func() any { return prefs.StartupCommand }, "htop -d 10", "terminalStartupCommand"},
		{"interface.appearance.scheme", map[string]any{"value": "dark"}, func() any { return prefs.Appearance }, "dark", "appearance"},
		{"terminal.cursor.blink", map[string]any{"value": "off"}, func() any { return prefs.CursorBlink }, "off", "terminalCursorBlink"},
		{"terminal.cursor.blink", map[string]any{"value": "custom"}, func() any { return prefs.CursorBlink }, "custom", "terminalCursorBlink"},
		{"terminal.cursor.interval", map[string]any{"value": float64(250)}, func() any { _, _, d, _ := cursorOptions(); return d }, 250 * time.Millisecond, "terminalCursorBlinkIntervalMilliseconds"},
		{"terminal.advanced_fonts.bold_italic", map[string]any{"value": "italic_only"}, func() any { return [2]bool{termFont.RegularBold, termFont.RegularItalic} }, [2]bool{true, false}, "terminalUsesBoldFace"},
		{"terminal.advanced_fonts.bold_italic", nil, func() any { return getBoldItalic() }, "neither", "terminalUsesItalicFace"},
		{"terminal.cursor.force", nil, func() any { return prefs.CursorForced }, true, "terminalCursorStyleForced"},
		{"terminal.typography.style", map[string]any{"value": "Light"}, func() any { return termFont.Face }, "Light", "terminalFontStyle"},
		{"terminal.advanced_fonts.synthesize", nil, func() any { return termFont.Synthesize }, true, "terminalSynthesizesMissingStyles"},
		{"terminal.keyboard.option", map[string]any{"value": "sends_alt"}, func() any { return prefs.OptionKey }, "sends_alt", "terminalOptionKeyBehavior"},
		{"terminal.advanced_fonts.smoothing", nil, func() any { return termFont.Thicken }, true, "terminalFontSmoothing"},
		{"interface.active_panes.active_border_animation", map[string]any{"value": "move"}, func() any { return prefs.ActiveBorderMotion }, "", "terminalCursorBlink"},
	}

	// when
	// ... each runs in turn, its setting read after it
	var got []any
	var kept []bool
	for _, c := range cases {
		run(a, "client.setting."+c.action, c.args)
		got = append(got, c.got())
		var file map[string]json.RawMessage
		b, _ := os.ReadFile(settingsPath())
		json.Unmarshal(b, &file)
		_, ok := file[c.key]
		kept = append(kept, ok)
	}

	// then
	// ... each changed its setting as Rex's does, a value GoRex lacks
	// changing nothing and saying so, and settings.json keeps it
	for i, c := range cases {
		if got[i] != c.want || !kept[i] {
			t.Errorf("%s %v: got %v, want %v; in settings.json %v", c.action, c.args, got[i], c.want, kept[i])
		}
	}
	if !strings.Contains(a.err, `"move"`) {
		t.Errorf("error %q", a.err)
	}
}

// TestProgramActivitySettings checks that with Badge Dock Icon off, a
// blocked program's notifications off and Terminal Notifications off, a
// program that blocks and one that notifies with OSC 9 in the background
// raise nothing.
func TestProgramActivitySettings(t *testing.T) {
	// given
	// ... an app in the background, its pane's shell ready, and the three settings off
	keepPrefs(t)
	a, tt := newTestApp(t)
	inBackground(t, true)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	run(a, "client.setting.notifications.activity.dock_badge", map[string]any{"value": false})
	run(a, "client.setting.notifications.activity.status_blocked", map[string]any{"notifications": false})
	run(a, "client.setting.notifications.macos.terminal_notifications", map[string]any{"value": false})

	// when
	// ... the program notifies with OSC 9, then blocks
	printOut(p, "\033]9;tests passed\033\\")
	report(p, "state=blocked:kind=question")
	waitFor(t, tt, "the blocked record", func() bool { r, _ := a.world.blockStatus(p.Block); return r.State == "blocked" })
	tt.Frame()

	// then
	// ... no notification showed, and the Dock badge counts nothing
	if len(posted.shown) > 0 || posted.badge != 0 || a.badged != 0 {
		t.Errorf("shown %q, badge %d", posted.shown, posted.badge)
	}
}

// TestAgentSettings checks that Integrate with Available Agents installs
// GoRex's skill into an agent found, Let Agents Name Sessions has it stop
// naming sessions, and Integrate off removes it.
func TestAgentSettings(t *testing.T) {
	// given
	// ... a home of the test's with Claude Code's directory, every agent's directory variable in it
	keepPrefs(t)
	a, _ := newTestApp(t)
	home := t.TempDir()
	for _, v := range []string{"CODEX_HOME", "OPENCODE_CONFIG_DIR", "XDG_CONFIG_HOME", "PI_CODING_AGENT_DIR"} {
		t.Setenv(v, filepath.Join(home, strings.ToLower(v)))
	}
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(home, ".claude"))
	t.Setenv("PATH", home)
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	st := openSettings(t, a)
	integrate, naming := settingTitled("Integrate with available agents"), settingTitled("Let agents name sessions")
	skill := filepath.Join(home, ".claude", "skills", "rex", "SKILL.md")

	// when
	// ... Integrate is turned on, then Let Agents Name Sessions off, then Integrate off
	a.settings.apply(integrate, true)
	installed := agentState
	a.settings.apply(naming, false)
	b, _ := os.ReadFile(skill)
	a.settings.apply(integrate, false)
	_, gone := os.Stat(skill)
	st.Frame()

	// then
	// ... the skill was installed naming sessions, then without, then went
	if !installed.integrated || !installed.naming || !strings.Contains(string(b), "--feature-session-naming=false") || !errors.Is(gone, os.ErrNotExist) || a.settings.err != "" {
		t.Errorf("installed %+v; skill %q; removed %v; error %q", installed, b, gone, a.settings.err)
	}
}

// settingTitled is the setting of a title.
func settingTitled(title string) *setting {
	return settingsList[slices.IndexFunc(settingsList, func(s *setting) bool { return s.title == title })]
}

// TestShortcutsPage checks that the Shortcuts page records a key for an
// action, shows it with Settings as where it comes from, and copies the
// recorded keys as Lua.
func TestShortcutsPage(t *testing.T) {
	// given
	// ... Settings, its keymap loaded, the Shortcuts page chosen in its sidebar
	keepPrefs(t)
	a, tt := newTestApp(t)
	a.loadKeymap(a.keymapArgs())
	tt.Frame()
	st := openSettings(t, a)
	st.Frame()
	if err := st.Click("Shortcuts"); err != nil {
		t.Fatal(err)
	}
	st.Frame()

	// when
	// ... Toggle Full Screen's Record… is clicked, ⌃⌥N pressed, and Copy as Lua clicked once the keymap has it
	if err := st.Click("Record a shortcut for Toggle Full Screen"); err != nil {
		t.Fatal(err)
	}
	st.Frame()
	st.Key(ui.Ctrl|ui.Alt, ui.KeyN)
	waitFor(t, tt, "the key in the keymap", func() bool { return slices.Contains(a.keysOf("client.window.fullscreen.toggle", nil), "ctrl+alt+n") })
	st.Frame()
	if err := st.Click("Copy as Lua"); err != nil {
		t.Fatal(err)
	}

	// then
	// ... Toggle Full Screen keeps its default key, gets ⌃⌥N from Settings, and the Lua binds it
	if !shows(st, keyLabel("ctrl+alt+n")) || !shows(st, "Settings") || !shows(st, keyLabel(keysOf("client.window.fullscreen.toggle")[0].key())) ||
		!strings.Contains(st.Clipboard(), `rex.bind("ctrl+alt+n", "client.window.fullscreen.toggle")`) {
		t.Errorf("clipboard %q; texts %q", st.Clipboard(), st.Texts())
	}
}

// TestResetShortcut checks that resetting an action's shortcuts brings
// back its key, which another action was given, taking it from that one.
func TestResetShortcut(t *testing.T) {
	// given
	// ... New Tab's default key (⌘T on macOS) recorded for New Window, which takes it from New Tab
	keepPrefs(t)
	a, tt := newTestApp(t)
	key := keysOf("client.tab.new")[0].key()
	a.setShortcut("client.window.new", key)
	waitFor(t, tt, "the recorded key", func() bool { return slices.Contains(a.keysOf("client.window.new", nil), key) })
	a.removeShortcut("client.tab.new", []string{key}, "default")

	// when
	// ... New Tab's shortcuts are reset
	a.resetShortcut("client.tab.new")
	waitFor(t, tt, "the key back", func() bool { return slices.Contains(a.keysOf("client.tab.new", nil), key) })

	// then
	// ... New Window has the key no more, and nothing is recorded for New Tab
	if slices.Contains(a.keysOf("client.window.new", nil), key) || changed("client.tab.new") {
		t.Errorf("layer %+v", prefs.Shortcuts)
	}
}

// TestLateKeymapAnswer checks that the server's answer to an earlier change
// of the shortcuts, landing after a later change's, does not undo it.
func TestLateKeymapAnswer(t *testing.T) {
	// given
	// ... the app, about to ask for the keymap as its shortcuts are, which a change then overtakes
	keepPrefs(t)
	a, tt := newTestApp(t)
	args, asked := a.keymapArgs()
	a.addShortcut("client.window.close", "ctrl+alt+w")
	shown := func() bool { return slices.Contains(a.keysOf("client.window.close", nil), "ctrl+alt+w") }
	waitFor(t, tt, "the key", shown)

	// when
	// ... the earlier request's answer lands
	a.loadKeymap(args, asked)
	tt.Frame()

	// then
	// ... the key stays
	if !shown() {
		t.Error("the earlier answer took the recorded key away")
	}
}

// TestSettingsFileTakenUp checks that a shortcut another program writes
// into settings.json binds its key, as Rex takes up its shortcuts file.
func TestSettingsFileTakenUp(t *testing.T) {
	// given
	// ... the app, then settings.json rewritten with ⌃⌥W for Close Window
	keepPrefs(t)
	a, tt := newTestApp(t)
	b, _ := json.Marshal(map[string]any{"shortcuts": keyLayer{Bindings: []keyBinding{{Keys: []string{"ctrl+alt+w"}, Action: "client.window.close"}}}})
	if err := os.WriteFile(settingsPath(), b, 0o600); err != nil {
		t.Fatal(err)
	}

	// when
	// ... the app looks at the file
	a.takeSettingsFile()

	// then
	// ... Close Window has the key
	waitFor(t, tt, "the key", func() bool { return slices.Contains(a.keysOf("client.window.close", nil), "ctrl+alt+w") })
}

// TestSettingsFileWatchedOnce checks that the app watches settings.json
// once, however often its last window closes and another opens.
func TestSettingsFileWatchedOnce(t *testing.T) {
	// given
	// ... the app
	s := &shared{}
	ended := make(chan bool, 2)

	// when
	// ... it starts the watch twice
	for range 2 {
		go func() { s.watchSettings(); ended <- true }()
	}

	// then
	// ... one of them ends at once
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("two watches of settings.json run")
	}
}

// TestRemoteControlOff checks that with Remote Control off the app
// refuses actions other clients ask of it.
func TestRemoteControlOff(t *testing.T) {
	// given
	// ... Remote Control off, and another client
	keepPrefs(t)
	a, tt := newTestApp(t)
	off := false
	prefs.RemoteControl = &off
	other, err := rex.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	performed := make(chan error, 1)

	// when
	// ... it asks the app to split its pane
	go func() {
		performed <- other.Call("client.perform", map[string]any{"client_id": a.client.ID, "action": "pane.split.right"}, nil)
	}()
	var perr error
	waitFor(t, tt, "the answer", func() bool {
		select {
		case perr = <-performed:
			return true
		default:
			return false
		}
	})

	// then
	// ... the app refused, its pane not split
	var apiErr *rex.APIError
	if !errors.As(perr, &apiErr) || apiErr.Code != rex.CodeRefused || len(a.tab().panes()) != 1 {
		t.Errorf("perform %v, %d panes", perr, len(a.tab().panes()))
	}
}

// TestShortcutsPageConfigKeys checks, as Rex's build 2304 fixed, that a
// key init.lua binds is listed once on the Shortcuts page, from the file,
// and that removing it there takes it off the keymap.
func TestShortcutsPageConfigKeys(t *testing.T) {
	// given
	// ... a configuration file binding ⌃⌥X to New Tab, and Settings on Shortcuts filtered to New Tab
	keepPrefs(t)
	a, tt := newConfiguredApp(t, func(string) string { return `rex.bind("ctrl+alt+x", "client.tab.new")` + "\n" })
	a.loadKeymap(a.keymapArgs())
	tt.Frame()
	st := openSettings(t, a)
	a.settings.page = "shortcuts"
	a.settings.filter = "new tab"
	st.Frame()
	label := keyLabel("ctrl+alt+x")
	listed := 0
	for _, s := range st.Texts() {
		if s == label {
			listed++
		}
	}

	// when
	// ... its remove button is clicked
	if err := st.Click("Remove " + label); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "the key off the keymap", func() bool { return !slices.Contains(a.keysOf("client.tab.new", nil), "ctrl+alt+x") })

	// then
	// ... it was listed once, from init.lua
	if listed != 1 || !shows(st, "init.lua") {
		t.Errorf("listed %d times; texts %q", listed, st.Texts())
	}
}

// TestInterfaceStyleMigration checks that settings.json's Interface Style
// of GoRex's before, Glass or Classic with Tint with Theme apart, loads
// as the Rex value that keeps both choices, that a Rex value stays, and
// that the file saved has no Tint with Theme of its own.
func TestInterfaceStyleMigration(t *testing.T) {
	// given
	// ... settings files with GoRex's old interface style and tint, and with Rex's value
	keepPrefs(t)
	t.Cleanup(applyThemes)
	serverDir(t)
	files := []string{
		`{"interfaceStyle":"glass"}`,
		`{"interfaceStyle":"classic"}`,
		`{"interfaceStyle":"glass","tintsInterfaceWithTheme":true}`,
		`{"interfaceStyle":"classic","tintsInterfaceWithTheme":true}`,
		`{"tintsInterfaceWithTheme":true}`,
		`{"interfaceStyle":"blendTheme"}`,
	}

	// when
	// ... each loads, and the settings are saved
	var got []string
	var saved []map[string]any
	for _, f := range files {
		os.WriteFile(settingsPath(), []byte(f), 0o600)
		prefs = settings{}
		loadSettings()
		got = append(got, prefs.InterfaceStyle)
		saveSettings()
		b, _ := os.ReadFile(settingsPath())
		var m map[string]any
		json.Unmarshal(b, &m)
		saved = append(saved, m)
	}

	// then
	// ... each is Rex's value for its surface and tint, and none is saved with a tint of its own
	want := []string{"modern", "system", "blendTheme", "useTheme", "useTheme", "blendTheme"}
	if !slices.Equal(got, want) {
		t.Errorf("interface styles %q, want %q", got, want)
	}
	for i, m := range saved {
		if _, ok := m["tintsInterfaceWithTheme"]; ok || m["interfaceStyle"] != want[i] {
			t.Errorf("%s saved as %v", files[i], m)
		}
	}
}

// TestInterfaceStyleSettings checks that Interface Style's Glass or
// Classic and Tint with Theme, Rex's two settings of one key, each change
// only their half of Rex's interfaceStyle.
func TestInterfaceStyleSettings(t *testing.T) {
	// given
	// ... the app at the default style, System
	keepPrefs(t)
	a, _ := newTestApp(t)
	var got []string

	// when
	// ... Tint with Theme is turned on, the style made Glass, then the tint turned off and the style made Classic
	for _, step := range []struct {
		key string
		v   any
	}{{"interface.appearance.tint", true}, {"interface.appearance.style", "glass"}, {"interface.appearance.tint", false}, {"interface.appearance.style", "classic"}} {
		run(a, "client.setting."+step.key, map[string]any{"value": step.v})
		got = append(got, prefs.InterfaceStyle)
	}

	// then
	// ... interfaceStyle goes through Rex's four values
	if want := []string{"useTheme", "blendTheme", "modern", "system"}; !slices.Equal(got, want) {
		t.Errorf("interface styles %q, want %q", got, want)
	}
}

// TestSettingsFrame checks that Settings is laid out as Rex's: an inset
// sidebar of pages with Search Settings above them, and a toolbar whose
// back and forward buttons go through the pages shown, titled with the
// page shown in place of a large title in the page.
func TestSettingsFrame(t *testing.T) {
	// given
	// ... Settings open on General
	keepPrefs(t)
	a, _ := newTestApp(t)
	st := openSettings(t, a)
	st.Frame()
	count := func(s string) int {
		return len(slices.DeleteFunc(st.Texts(), func(x string) bool { return x != s }))
	}
	canvas, panel := st.Image().RGBAAt(4, 300), st.Image().RGBAAt(14, 300)

	// when
	// ... Themes is chosen in the sidebar, then Back and Forward are clicked
	click := func(s string) {
		t.Helper()
		if err := st.Click(s); err != nil {
			t.Fatalf("%v; texts %q", err, st.Texts())
		}
		st.Frame()
	}
	click("Themes")
	themes := count("Themes")
	click("Back")
	back := a.settings.page
	click("Forward")

	// then
	// ... the sidebar stands 8 points in from the window's edge, the toolbar names the page, and Back and Forward went to General and Themes
	if canvas == panel || !shows(st, "Search Settings") || themes != 2 || back != "general" || a.settings.page != "themes" {
		t.Errorf("canvas %v, sidebar %v; \"Themes\" shown %d times; back to %q, forward to %q; texts %q", canvas, panel, themes, back, a.settings.page, st.Texts())
	}
}

// TestSettingsRows checks a setting's row against Rex's (shot 02-b): in
// a borderless box its text 10 points in, a row with help about 45 tall.
// TestNumberValues checks that a number setting shows its value beside
// its stepper, as Rex's field does, and its new value once changed.
func TestNumberValues(t *testing.T) {
	// given
	// ... Settings open on Terminal, its font size 13
	keepPrefs(t)
	prefs.FontSize = 13
	a, _ := newTestApp(t)
	st := openSettings(t, a)
	a.settings.page = "terminal"
	st.Frame()
	before := st.HasText("13")

	// when
	// ... the font size changes to 14.5
	prefs.FontSize = 14.5
	st.Frame()

	// then
	// ... the row showed 13, and shows 14.5 after
	if !before || !st.HasText("14.5") {
		t.Errorf("13 shown %v, 14.5 shown after %v", before, st.HasText("14.5"))
	}
}

func TestSettingsRows(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Rex's look was measured in macOS's system font; elsewhere the app's text is another font's size")
	}
	// given
	// ... Settings open dark on Themes
	keepPrefs(t)
	a, _ := newTestApp(t)
	st := openSettings(t, a)
	st.SetDark(true)
	a.settings.page = "themes"
	st.Frame()

	// when
	// ... the Import row is drawn
	st.Frame()
	r, _ := st.Find("Import a Ghostty or iTerm theme file")
	img := st.Image()
	button, _ := st.Find("Import")
	x := int(button.X) - 20 // clear of the text and the box's rounded corners
	fill := img.RGBAAt(x, int(r.Y))
	top, bottom := int(r.Y), int(r.Y)
	for img.RGBAAt(x, top-1) == fill {
		top--
	}
	for img.RGBAAt(x, bottom+1) == fill {
		bottom++
	}

	// then
	// ... the box starts 10 points left of the text, borderless (its edge its fill), and is 44 to 46 tall
	edge, outside := img.RGBAAt(int(r.X)-9, int(r.Y+r.H/2)), img.RGBAAt(int(r.X)-12, int(r.Y+r.H/2))
	if h := bottom - top + 1; h < 44 || h > 46 || edge != fill || outside == fill {
		t.Errorf("box %d tall, fill %v, edge %v, outside %v", h, fill, edge, outside)
	}
	// ... filled with the theme's surface, lighter than the canvas around it, as Rex's (shot 02-b)
	box := colorsFor(true).box
	if fill.R != box.R || fill.G != box.G || fill.B != box.B || int(fill.R)+int(fill.G)+int(fill.B) <= int(outside.R)+int(outside.G)+int(outside.B) {
		t.Errorf("box fill %v, want the surface %v and lighter than the canvas %v", fill, box, outside)
	}
}
