package main

import (
	"slices"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/ui"
)

// TestTabPlacement checks that Toolbar Layout puts the sidebar right of
// the panes, and the tabs below them, as story 116 has it.
func TestTabPlacement(t *testing.T) {
	// given
	// ... the app with its sidebar on the right
	keepPrefs(t)
	prefs.SidebarPosition = "right"
	a, tt := newTestApp(t)
	tt.Frame()
	sidebar, _ := tt.Find("Sidebar")
	panes := a.area

	// when
	// ... the tabs go on top, below the panes
	a.change(settingNamed("interface.toolbar.layout"), "below")
	tt.Frame()
	tt.Frame() // the panes' bounds are those of the frame before
	bar, _ := tt.Find("Tabs")

	// then
	// ... the sidebar was right of the panes, then the tab bar is below them
	if sidebar.X < panes.X+panes.W || bar.Y < a.area.Y+a.area.H {
		t.Errorf("sidebar at %v, panes at %v; then tabs at %v, panes at %v", sidebar, panes, bar, a.area)
	}
}

// TestRevealPaneHeader checks that with Pane Header Behavior hidden a
// pane shows no header until Reveal Pane Header.
func TestRevealPaneHeader(t *testing.T) {
	// given
	// ... headers hidden, and the pane's shell ready
	keepPrefs(t)
	prefs.PaneHeaders = "hidden"
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Frame()
	_, hidden := tt.Find("Split Right")

	// when
	// ... Reveal Pane Header runs
	run(a, "client.pane_header.reveal", nil)
	tt.Frame()

	// then
	// ... the header, with its buttons, shows only then
	if _, revealed := tt.Find("Split Right"); hidden || !revealed {
		t.Errorf("header shown while hidden %v; texts after %q", hidden, tt.Texts())
	}
}

// TestFocusFollowsMouse checks that with Focus Follows Mouse on, the
// pane the pointer moves onto takes the focus.
func TestFocusFollowsMouse(t *testing.T) {
	// given
	// ... two panes, the right one focused
	keepPrefs(t)
	prefs.FocusFollowsMouse = true
	a, tt := newTestApp(t)
	left := a.tab().Focus
	a.split(false)
	tt.Frame()

	// when
	// ... the pointer moves onto the left one
	b := left.bounds
	tt.Move(b.X+b.W/2, b.Y+b.H/2)
	tt.Frame()

	// then
	// ... it has the focus
	if a.tab().Focus != left {
		t.Errorf("focus on %v, not the left pane %v", a.tab().Focus.Block, left.Block)
	}
}

// TestStartupCommand checks that a new tab runs Startup Command, its
// quotes taken as a shell takes them.
func TestStartupCommand(t *testing.T) {
	// given
	// ... a Startup Command whose argument is quoted
	keepPrefs(t)
	// Single quotes keep a Windows path's backslashes.
	prefs.StartupCommand = `'` + standinBin + `' print "started by"' the'\ setting sleep 600`
	a, tt := newTestApp(t)

	// when
	// ... a tab opens
	run(a, "client.tab.new", nil)
	p := a.tab().Focus

	// then
	// ... it runs the command
	waitFor(t, tt, "the command's output", func() bool { return p.term != nil && strings.Contains(p.term.Text(), "started by the setting") })
}

// TestClosingLastTab checks that closing a session's last tab closes the
// session, the window showing another, as Closing Last Tab has it by
// default.
func TestClosingLastTab(t *testing.T) {
	// given
	// ... the app's session with one tab, and another session
	keepPrefs(t)
	a, tt := newTestApp(t)
	first := a.session
	if err := a.client.Call("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": shell("", 0, 0)}}}, nil); err != nil {
		t.Fatal(err)
	}

	// when
	// ... its tab closes
	a.closeTab(a.tabs[0])

	// then
	// ... the first session is gone, and the window shows the other
	waitFor(t, tt, "the other session", func() bool {
		tt.Frame()
		return a.session != first && a.session != "" && len(a.tabs) == 1
	})
	if list := a.sessions(); len(list) != 1 {
		t.Errorf("sessions %+v", list)
	}
}

// TestQuickTerminalPlacement checks that the quick terminal opens against
// the edge it is pinned to, its share of the display's width and height.
func TestQuickTerminalPlacement(t *testing.T) {
	// given
	// ... the quick terminal pinned right, 30% wide and 50% high
	keepPrefs(t)
	prefs.QuickPin = "right"
	w, h := 30.0, 50.0
	prefs.QuickWidth, prefs.QuickHeight = &w, &h

	// when
	// ... placed on a display's work area
	r := quickRect(mygo.Rectangle{X: 100, Y: 25, Width: 1000, Height: 800})

	// then
	// ... it is against the right edge, centred down it
	if want := (mygo.Rectangle{X: 800, Y: 225, Width: 300, Height: 400}); r != want {
		t.Errorf("placed at %+v, want %+v", r, want)
	}
}

// TestCopyOnSelection checks that with Copy on Selection on, text dragged
// over in a pane is copied as the pointer lets go.
func TestCopyOnSelection(t *testing.T) {
	// given
	// ... a pane whose shell printed a word, Copy on Selection turned on
	keepPrefs(t)
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Type(standinLine(hexStep(clearScreen + "selectme\n")))
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the word", func() bool {
		return strings.Count(p.term.Text(), "selectme") == 1 && !strings.Contains(p.term.Text(), "echo")
	})
	run(a, "client.setting.terminal.selection.copy_on_select", nil)
	tt.SetClipboard("")
	tt.Frame()
	r, _ := tt.Find("Terminal")

	// when
	// ... the pointer drags across the first row
	tt.Press(r.X+2, r.Y+12)
	tt.Move(r.X+r.W-4, r.Y+12)
	tt.Release(r.X+r.W-4, r.Y+12)

	// then
	// ... the word is on the clipboard
	if got := tt.Clipboard(); !strings.Contains(got, "selectme") {
		t.Errorf("clipboard %q", got)
	}
}

// TestSelectionCellColours checks that with Selection Background Cell
// Foreground, a selection is filled with its cells' text colour.
func TestSelectionCellColours(t *testing.T) {
	// given
	// ... a pane whose second row, empty and away from the cursor, is
	// selected, and Selection Background Cell Foreground
	keepPrefs(t)
	a, tt := newTestApp(t)
	p, cell, _ := catPane(t, a, tt, "")
	r, _ := tt.Find("Terminal")
	p.term.Select(&terminal.Span{Row: 1, Col: 0, EndRow: 1, EndCol: 10}, false)

	// when
	// ... the selection takes the cells' colours
	run(a, "client.setting.terminal.selection.background", map[string]any{"value": "cell_foreground"})
	tt.Frame()

	// then
	// ... the top of the selection's row is the text's colour
	got := tt.Image().RGBAAt(int(r.X+20), int(r.Y+cell[1]+5)) // the Tester draws at scale 1
	want := ui.Hex(themeOf(a.dark).Foreground)
	if got.R != want.R || got.G != want.G || got.B != want.B {
		t.Errorf("selection drawn %v, want %v", got, want)
	}
}

// TestLinksThatOpenApps checks that a link to another app asks first,
// and that Always Open trusts its scheme, its links opening without
// asking after.
func TestLinksThatOpenApps(t *testing.T) {
	// given
	// ... a pane showing an ssh:// link at its top, and a stand-in for the system's handler
	keepPrefs(t)
	a, tt := newTestApp(t)
	browser := opened(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Type(standinLine(hexStep(clearScreen + "ssh://host.invalid\n")))
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the link", func() bool {
		return strings.Count(p.term.Text(), "ssh://") == 1 && !strings.Contains(p.term.Text(), "echo")
	})
	tt.Frame()
	r, _ := tt.Find("Terminal")

	// when
	// ... it is Command-clicked, Always Open chosen, then Command-clicked again
	tt.ClickAtWith(ui.Cmd, r.X+20, r.Y+10)
	tt.Frame()
	asked := tt.HasText("Always Open")
	tt.Click("Always Open")
	tt.Frame()
	first := next(t, tt, browser)
	tt.ClickAtWith(ui.Cmd, r.X+20, r.Y+10)
	tt.Frame()
	second := next(t, tt, browser)

	// then
	// ... it asked once, then opened the link both times, ssh trusted
	if !asked || tt.HasText("Always Open") || first != "ssh://host.invalid" || second != first || !slices.Equal(prefs.TrustedLinks, []string{"ssh"}) {
		t.Errorf("asked %v, opened %q and %q, trusted %q", asked, first, second, prefs.TrustedLinks)
	}
}

// TestCharacterSpacing checks that Character Spacing in percent widens a
// pane's cells, the pane then holding fewer columns.
func TestCharacterSpacing(t *testing.T) {
	// given
	// ... a pane shown
	keepPrefs(t)
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Frame()
	waitFor(t, tt, "the view's size", func() bool { cols, _ := p.term.Size(); want, _ := p.stream.Size(); return cols == want })
	before, _ := p.term.Size()

	// when
	// ... characters are spaced half as wide again
	run(a, "client.setting.terminal.advanced_fonts.character_spacing", map[string]any{"value": "50%"})
	// The screen takes the size the server's terminal takes.
	waitFor(t, tt, "the new size", func() bool { after, _ := p.term.Size(); return after != before })

	// then
	// ... the pane holds about two thirds of its columns, cells being whole pixels
	if after, _ := p.term.Size(); after > before*3/4 || after < before/2 {
		t.Errorf("%d columns, then %d", before, after)
	}
}

// TestTerminalAnchoring checks that with Terminal Anchoring Bottom a
// pane's rows sit lower, the room left over above them.
func TestTerminalAnchoring(t *testing.T) {
	// given
	// ... a pane's shell ready, its cursor on the first row
	keepPrefs(t)
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Frame()
	top, _ := tt.TextCaret()

	// when
	// ... Terminal Anchoring is Bottom
	run(a, "client.setting.developer.experimental.terminal_anchor", map[string]any{"value": "bottom"})
	tt.Frame()
	tt.Frame()

	// then
	// ... the cursor's row is lower
	if bottom, _ := tt.TextCaret(); bottom.Y <= top.Y {
		t.Errorf("cursor at %v, then %v", top, bottom)
	}
}

// TestKeptSessionNewTab checks that with Closing Last Tab Keep Session,
// the last tab's program exiting keeps the session, which shows a New
// Tab button that opens a tab in it.
func TestKeptSessionNewTab(t *testing.T) {
	// given
	// ... Keep Session, and a session of one tab whose shell is ready
	keepPrefs(t)
	prefs.LastTab = "keep_session"
	a, tt := newTestApp(t)
	session := a.session
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	time.Sleep(300 * time.Millisecond) // a login shell that ends sooner counts as failing, and stays

	// when
	// ... the shell exits, and New Tab is clicked
	p.term.Send([]byte("exit\r"))
	waitFor(t, tt, "the tab gone", func() bool { tt.Frame(); return len(a.tabs) == 0 })
	empty := tt.HasText("This session has no tabs.")
	if err := tt.Click("New Tab in This Session"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "a new tab", func() bool { tt.Frame(); return len(a.tabs) == 1 })

	// then
	// ... the window showed the session empty, and still shows it
	if !empty || a.session != session {
		t.Errorf("empty shown %v; session %s, was %s", empty, a.session, session)
	}
}

// TestInterfaceStyle checks that Interface Style Glass draws the sidebar
// and the panes in glass, lit along their rims, where Classic draws
// flat cards, and that Regular panes are not glass in it.
func TestInterfaceStyle(t *testing.T) {
	// given
	// ... the app in the Classic style, its sidebar's and pane's top edges
	keepPrefs(t)
	a, tt := newTestApp(t)
	tt.Frame()
	sidebar, _ := tt.Find("Sidebar")
	pane := a.tab().Focus
	edge := func(r ui.Rect) [4]uint8 {
		c := tt.Image().RGBAAt(int(r.X+r.W/2), int(r.Y+1.5))
		return [4]uint8{c.R, c.G, c.B, c.A}
	}
	classic := [2][4]uint8{edge(sidebar), edge(pane.bounds)}

	// when
	// ... Interface Style becomes Glass, then the pane material Regular
	run(a, "client.setting.interface.appearance.style", map[string]any{"value": "glass"})
	tt.Frame()
	glassy := [2][4]uint8{edge(sidebar), edge(pane.bounds)}
	a.change(settingTitled("Pane material"), "regular")
	tt.Frame()
	regular := edge(pane.bounds)

	// then
	// ... both edges change in glass, and the pane's changes again with
	// Regular, which takes the Glass style's materials for panes without
	// glass (Rex's panesWithoutGlass), not Classic's
	if glassy[0] == classic[0] || glassy[1] == classic[1] || regular == glassy[1] {
		t.Errorf("classic edges %v, glass %v, regular pane %v", classic, glassy, regular)
	}
}

// TestSpecularHighlights checks that, in the Glass style, the edge of a
// pane facing the focused one catches its highlight's colour with
// Specular highlights on, and not with it off.
func TestSpecularHighlights(t *testing.T) {
	// given
	// ... two panes of glass, the right one focused with its edges
	// highlighted, and Developer's Advanced appearance on
	keepPrefs(t)
	a, tt := newTestApp(t)
	left := a.tab().Focus
	a.split(false)
	a.change(settingTitled("Interface style"), "glass")
	a.change(settingTitled("Highlight active pane edges"), true)
	a.change(settingTitled("Advanced appearance"), true)
	edge := func() [3]uint8 {
		tt.Frame()
		tt.Frame()
		b := left.bounds
		c := tt.Image().RGBAAt(int(b.X+b.W-3), int(b.Y+b.H/2))
		return [3]uint8{c.R, c.G, c.B}
	}
	plain := edge()

	// when
	// ... Specular highlights are turned on
	a.change(settingTitled("Specular highlights"), true)
	lit := edge()

	// then
	// ... the left pane's right edge changes, toward the highlight
	hl, _ := a.highlight(map[bool]*colors{false: &lightColors, true: &darkColors}[a.dark])
	dist := func(c [3]uint8) float32 {
		return abs(float32(c[0])-float32(hl.R)) + abs(float32(c[1])-float32(hl.G)) + abs(float32(c[2])-float32(hl.B))
	}
	if lit == plain || dist(lit) >= dist(plain) {
		t.Errorf("edge %v, lit %v; highlight %v", plain, lit, hl)
	}
}

// TestQuickTerminalTransparency checks that the quick terminal's
// Transparency fades its window's colours, for the blur behind it to
// show, and that its material is the desktop's blur only while it does.
func TestQuickTerminalTransparency(t *testing.T) {
	// given
	// ... the quick terminal's window at no transparency
	keepPrefs(t)
	a, tt := newTestApp(t)
	a.quick = true
	tt.Frame()
	alpha := func() uint8 {
		b := a.tab().Focus.bounds
		return tt.Image().RGBAAt(int(b.X+b.W/2), int(b.Y+b.H+3)).A
	}
	opaque, before := alpha(), quickVibrancy()

	// when
	// ... Transparency becomes 40%
	a.change(settingTitled("Transparency"), float64(40))
	tt.Frame()

	// then
	// ... the window's background below the pane fades to about 60% (its tint over it), over the blur
	if got := alpha(); opaque != 255 || got > 175 || before != mygo.VibrancyNone || quickVibrancy() != mygo.VibrancyWindow {
		t.Errorf("alpha %d, then %d; vibrancy %q, then %q", opaque, got, before, quickVibrancy())
	}
}

// TestWindowTransparency checks that Window transparency fades a
// workspace window's colours over a blur of the desktop only with
// Advanced customization on, and that Use system appearance when
// inactive draws the window opaque without the focus.
func TestWindowTransparency(t *testing.T) {
	// given
	// ... a workspace window, Developer's Advanced appearance on, its
	// transparency 40% with Advanced customization off, and a way to take
	// the focus from it
	keepPrefs(t)
	a, tt := newTestApp(t)
	focused := true
	appFocused = func(*App) bool { return focused }
	t.Cleanup(func() { appFocused = func(a *App) bool { return a.win == nil || a.win.IsFocused() } })
	alpha := func() uint8 {
		tt.Frame()
		b := a.tab().Focus.bounds
		return tt.Image().RGBAAt(int(b.X+b.W/2), int(b.Y+b.H+3)).A
	}
	a.change(settingTitled("Advanced appearance"), true)
	a.change(settingTitled("Window transparency"), float64(40))
	plain, plainBlur := alpha(), windowVibrancy()

	// when
	// ... Advanced customization is turned on; then the window loses the
	// focus, without and with Use system appearance when inactive
	a.change(settingTitled("Enable advanced customization"), true)
	faded, blur := alpha(), windowVibrancy()
	focused = false
	inactive := alpha()
	a.change(settingTitled("Use system appearance when inactive"), true)
	system := alpha()

	// then
	// ... the window is opaque until then, fades to about 60% over the
	// blur, stays faded without the focus, and is opaque with the system's
	// appearance
	if plain != 255 || plainBlur != mygo.VibrancyNone || faded > 175 || blur != mygo.VibrancyWindow || inactive > 175 || system != 255 {
		t.Errorf("alpha %d (%q), advanced %d (%q), inactive %d, with the system's appearance %d", plain, plainBlur, faded, blur, inactive, system)
	}
}

// TestTrackpadGestures checks that spreading two fingers over a pane
// zooms it and pinching them restores it, that two fingers swiping left
// hide the sidebar and swiping right show it, and that with ⌥ held the
// swipe is the content's.
func TestTrackpadGestures(t *testing.T) {
	// given
	// ... two panes, the right one focused, and the sidebar shown
	keepPrefs(t)
	a, tt := newTestApp(t)
	left := a.tab().Focus
	a.split(false)
	tt.Frame()
	tt.Frame()
	b := left.bounds
	x, y := b.X+b.W/2, b.Y+b.H/2

	// when
	// ... two fingers spread over the left pane, then pinch; then swipe
	// left, left with ⌥ held, and right
	tt.Magnify(x, y, 0.4)
	zoomed := a.tab().zoomed(left)
	tt.Magnify(x, y, -0.4)
	restored := a.tab().zoomed(left)
	tt.TrackpadScroll(0, x, y, 120, 0)
	hidden := a.noSidebar
	tt.TrackpadScroll(ui.Alt, x, y, -120, 0)
	keptWithAlt := a.noSidebar
	tt.TrackpadScroll(0, x, y, -120, 0)

	// then
	// ... the left pane zooms then is restored, and the sidebar hides, stays
	// hidden, then shows
	if zoomed != left || restored != nil || !hidden || !keptWithAlt || a.noSidebar {
		t.Errorf("zoomed %v, restored %v; sidebar hidden %v, with ⌥ %v, at the end %v", zoomed, restored, hidden, keptWithAlt, a.noSidebar)
	}
}

// TestFontFaces checks that Font Style draws regular text in the face it
// names, and that Force Bold and Italic Styles, which shows for a font
// with no bold or italic face, draws its bold thicker.
func TestFontFaces(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("MyGo picks a font's faces by name on macOS alone, and Monaco is macOS's")
	}
	// given
	// ... a pane showing a line of text, then one of bold text (another, for
	// waiting on the screen to tell the two apart)
	keepPrefs(t)
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	show := func(line, want string) {
		tt.Type(standinLine(hexStep(clearScreen + line + "\n")))
		tt.Key(0, ui.KeyEnter)
		waitFor(t, tt, want, func() bool { return strings.HasPrefix(p.term.Text(), want) })
	}
	tt.Frame()
	r, _ := tt.Find("Terminal")
	ink := func() int {
		tt.Frame()
		img, sum := tt.Image(), 0
		for y := int(r.Y); y < int(r.Y)+12; y++ {
			for x := int(r.X); x < int(r.X)+70; x++ {
				c := img.RGBAAt(x, y)
				sum += 765 - int(c.R) - int(c.G) - int(c.B)
			}
		}
		return sum
	}
	set := func(title string, v any) { a.change(settingTitled(title), v) }
	show("WWWWWWWWWW", "WWWWWWWWWW")
	regular := ink()

	// when
	// ... Bold is the font style; then, back to Automatic, the font is
	// Monaco, which has one face, its bold shown without and with Force
	// Bold and Italic Styles
	set("Font style", "Bold")
	styled := ink()
	set("Font style", "")
	set("Terminal font", "Monaco")
	show("\033[1mMMMMMMMMMM\033[0m", "MMMMMMMMMM")
	shown, plain := lacksStyles(), ink()
	set("Force bold and italic styles", true)
	forced := ink()

	// then
	// ... the bold face and the forced bold draw more ink
	if styled <= regular || !shown || forced <= plain {
		t.Errorf("ink %d, in Bold %d; Monaco lacks styles %v, its bold %d, forced %d", regular, styled, shown, plain, forced)
	}
}

// TestDisplayP3 checks that Use Display P3 color space draws the colours
// programs give as Display P3's.
func TestDisplayP3(t *testing.T) {
	// given
	// ... a pane showing cells of an RGB background
	keepPrefs(t)
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Type(standinLine(hexStep(clearScreen + "\033[48;2;200;100;50m    \033[0mX\n")))
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the cells", func() bool { return strings.HasPrefix(p.term.Text(), "    X") })
	tt.Frame()
	r, _ := tt.Find("Terminal")
	at := func() ui.Color {
		tt.Frame()
		c := tt.Image().RGBAAt(int(r.X+10), int(r.Y+7))
		return ui.RGB(c.R, c.G, c.B)
	}
	srgb := at()

	// when
	// ... Display P3 is turned on
	a.change(settingTitled("Use Display P3 color space"), true)
	p3 := at()

	// then
	// ... the cells draw sRGB's 200, 100, 50, then Display P3's
	if want := ui.P3(200, 100, 50).SRGB(); srgb != ui.RGB(200, 100, 50) || p3 != want {
		t.Errorf("sRGB %v, Display P3 %v, want %v", srgb, p3, want)
	}
}

// TestTextColours checks that Improve Text Contrast draws text too close
// to its background in black or white, and that Force Theme Palette for
// Text draws RGB text in one of the theme's 16 colours.
func TestTextColours(t *testing.T) {
	// given
	// ... a pane showing blocks of near-white, then of dark red, RGB text
	keepPrefs(t)
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Type(standinLine(hexStep(clearScreen + "\033[38;2;250;250;250m████\033[38;2;140;20;30m████\033[0m\n")))
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the blocks", func() bool { return strings.HasPrefix(p.term.Text(), "████████") })
	tt.Frame()
	r, _ := tt.Find("Terminal")
	at := func(col float32) [3]uint8 {
		tt.Frame()
		c := tt.Image().RGBAAt(int(r.X+col*7+3), int(r.Y+7))
		return [3]uint8{c.R, c.G, c.B}
	}
	pale, red := at(1), at(5)

	// when
	// ... text contrast is improved, then the theme palette forced
	a.change(settingTitled("Improve text contrast"), true)
	contrasted := at(1)
	a.change(settingTitled("Improve text contrast"), false)
	a.change(settingTitled("Force theme palette for text"), true)
	mapped := at(5)

	// then
	// ... the pale blocks draw black, and the red ones in one of the theme's 16 colours
	var ansi [][3]uint8
	for _, h := range themeOf(false).ANSI {
		c := ui.Hex(h)
		ansi = append(ansi, [3]uint8{c.R, c.G, c.B})
	}
	if contrasted != [3]uint8{0, 0, 0} || !slices.Contains(ansi, mapped) || mapped == red {
		t.Errorf("pale %v, contrasted %v; red %v, mapped %v of %v", pale, contrasted, red, mapped, ansi)
	}
}

// TestProgramColours checks that Fill with Program Colors Always gives
// the padding the background a program paints its screen with, and
// Include Pane Header the header too, where Automatic leaves them for a
// program that is not full-screen.
func TestProgramColours(t *testing.T) {
	// given
	// ... a pane whose shell paints its whole screen green, Fill Automatic,
	// and no animation, the pane's colours showing at once
	keepPrefs(t)
	prefs.PaddingColor = "automatic"
	prefs.AnimationStyle = "off"
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Type(standinLine(hexStep("\033[48;2;10;80;40m\033[2J\033[H")))
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the green screen", func() bool { _, ok := p.term.EdgeBackground(); tt.Frame(); return ok })
	at := func() [2][3]uint8 {
		tt.Frame()
		tt.Frame()
		b, img := p.bounds, tt.Image()
		pad, head := img.RGBAAt(int(b.X+3), int(b.Y+b.H/2)), img.RGBAAt(int(b.X+b.W/2), int(b.Y+4))
		return [2][3]uint8{{pad.R, pad.G, pad.B}, {head.R, head.G, head.B}}
	}
	automatic := at()

	// when
	// ... Fill becomes Always, then Include Pane Header is on
	a.change(settingTitled("Fill with program colors"), "always")
	always := at()
	a.change(settingTitled("Include pane header"), true)
	header := at()

	// then
	// ... the padding is green only with Always, the header only with Include Pane Header
	green := [3]uint8{10, 80, 40}
	if automatic[0] == green || always[0] != green || always[1] == green || header[1] != green {
		t.Errorf("automatic %v, always %v, with the header %v", automatic, always, header)
	}
}

// TestIcons checks that Nerd Font icons, which JetBrains Mono and the
// system's fonts lack, draw with the default settings in a terminal and in
// a tab's title, rather than all as the box of a missing character.
func TestIcons(t *testing.T) {
	// given
	// ... a pane showing a shell; Rex's browser's folder, file, image and
	// archive, and U+F8F0, which no font has
	keepPrefs(t)
	registerFonts()
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	icons := []string{"\uf8f0", "\uf07b", "\uf016", "\uf1c5", "\uf1c6"}
	crop := func(r ui.Rect) string {
		tt.Frame()
		img, out := tt.Image(), []byte{}
		for y := int(r.Y); y < int(r.Y+r.H); y++ {
			for x := int(r.X); x < int(r.X+r.W); x++ {
				c := img.RGBAAt(x, y)
				out = append(out, c.R, c.G, c.B)
			}
		}
		return string(out)
	}

	// when
	// ... the terminal shows each, and then the tab is named each
	terminal, title := map[string]bool{}, map[string]bool{}
	for _, icon := range icons {
		tt.Type(standinLine(hexStep(clearScreen + icon + "\n")))
		tt.Key(0, ui.KeyEnter)
		waitFor(t, tt, "the icon", func() bool { return strings.HasPrefix(p.term.Text(), icon) })
		r, _ := tt.Find("Terminal")
		terminal[crop(ui.Rect{X: r.X, Y: r.Y, W: 20, H: 20})] = true
	}
	for _, icon := range icons {
		name := icon + "tab"
		if err := a.client.Call("session.set_window_label", map[string]any{"session_id": a.session, "window_id": a.tabs[0].WID, "label": name}, nil); err != nil {
			t.Fatal(err)
		}
		waitFor(t, tt, "the tab's name", func() bool { return tt.HasText(name) })
		r, ok := tt.Find(name + " ") // and no detail
		if !ok {
			t.Fatalf("no tab is named %q: %q", name, tt.Texts())
		}
		// The half with the name, not the dot of an active shell.
		title[crop(ui.Rect{X: r.X, Y: r.Y, W: r.W / 2, H: r.H})] = true
	}

	// then
	// ... no two look the same
	if len(terminal) != len(icons) || len(title) != len(icons) {
		t.Errorf("%d icons look %d ways in the terminal and %d in the tab's title", len(icons), len(terminal), len(title))
	}
}
