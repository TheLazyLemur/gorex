//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gorex/internal/blockplugin"

	"go.mitchellh.com/libghostty"
)

// The terminal's methods that change its state: reset, clear and
// set_theme.

func (s *Server) terminalReset(_ *ctrl, b *block, _ struct{}) (struct{}, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return struct{}{}, nil
	}
	// CAN ends a sequence the program left unfinished, so the reset goes
	// in at once, as Rex sends it; the theme's colours stay.
	seq := []byte("\x18\x1bc")
	b.vt.VTWrite(seq)
	for st := range b.streams {
		st.push(seq)
	}
	b.release()
	b.applyTheme()
	b.redraw()
	return struct{}{}, nil
}

// redraw asks a terminal UI to draw its screen again, by telling it its
// size, as Rex does; under b.mu.
func (b *block) redraw() {
	if b.tui != nil {
		b.tui.push(uiFrame{size: &blockplugin.TerminalSize{Columns: b.cols, Rows: b.rows, CellWidth: b.cellW, CellHeight: b.cellH}}, false)
	}
}

func (s *Server) terminalClear(_ *ctrl, b *block, _ struct{}) (struct{}, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return struct{}{}, nil
	}
	defer b.redraw()
	if screen, _ := b.vt.ActiveScreen(); screen == libghostty.ScreenAlternate {
		return struct{}{}, nil
	}
	// shortcut: at a shell's prompt, as OSC 133 marks it, Ghostty clears the whole screen and sends the shell a form feed to draw its prompt again; GoRex clears as away from one. Until a scenario with a marked prompt settles what Rex does there.
	// The rows above the cursor's go, which brings its row to the top,
	// then the scrollback, by the sequences Rex sends.
	var seq []byte
	if y, _ := b.vt.CursorY(); y > 0 {
		seq = fmt.Appendf(seq, "\x1b7\x1b[H\x1b[%dM\x1b8\x1b[%dA", y, y)
	}
	b.inject(append(seq, "\x1b[3J"...))
	return struct{}{}, nil
}

// setThemeIn is set_theme's arguments, a Theme.
type setThemeIn = Theme

func (s *Server) terminalSetTheme(c *ctrl, b *block, in setThemeIn) (struct{}, error) {
	if err := in.check(); err != nil {
		return struct{}{}, apiErr(CodeBadRequest, "%v", err)
	}
	s.mu.Lock()
	if b.themes == nil {
		b.themes = map[*ctrl]Theme{}
	}
	c = b.actor(s, c)
	b.themes[c] = in
	apply := b.owner == nil || b.owner == c
	s.mu.Unlock()
	if apply {
		b.setTheme(in)
	}
	return struct{}{}, nil
}

var hexColour = regexp.MustCompile(`^#?[0-9A-Fa-f]{6}$`)

// check checks a theme's colours.
func (t Theme) check() error {
	for _, c := range []struct{ name, v string }{{"foreground", t.Foreground}, {"background", t.Background}, {"cursor", t.Cursor}} {
		if c.v != "" && !hexColour.MatchString(c.v) {
			return fmt.Errorf("%s color %q must be #RRGGBB or RRGGBB", c.name, c.v)
		}
	}
	for _, p := range t.Palette {
		i, c, ok := strings.Cut(p, "=")
		n, err := strconv.Atoi(i)
		if !ok || err != nil || n < 0 || n > 255 || !hexColour.MatchString(c) {
			return fmt.Errorf("palette entry %q must be index=#RRGGBB with an index from 0 to 255", p)
		}
	}
	if t.Scheme != "" && t.Scheme != "light" && t.Scheme != "dark" {
		return fmt.Errorf("scheme %q must be light or dark", t.Scheme)
	}
	return nil
}

func (t Theme) builtIn() bool {
	return t.Foreground == "" && t.Background == "" && t.Cursor == "" && len(t.Palette) == 0 && t.Scheme == ""
}

// themeMsg is the stream's message of a terminal's colours.
type themeMsg struct {
	Type string `json:"type"`
	Theme
}

// setTheme gives the terminal new default colours, and tells the
// streams when they change.
func (b *block) setTheme(t Theme) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.theme = t
	b.applyTheme()
	for st := range b.streams {
		st.message(themeMsg{Type: "theme", Theme: t})
	}
}

// applyTheme sets the terminal's default colours to its theme's.
// light reports whether programs asking hear the theme is light: as its
// scheme says, or else by its background's brightness, no background
// counting as dark.
func (t Theme) light() bool {
	if t.Scheme != "" || t.Background == "" {
		return t.Scheme == "light"
	}
	n, _ := strconv.ParseUint(strings.TrimPrefix(t.Background, "#"), 16, 32)
	r, g, b := float64(n>>16&0xff), float64(n>>8&0xff), float64(n&0xff)
	return 0.299*r+0.587*g+0.114*b > 127.5
}

func (b *block) applyTheme() {
	rgb := func(v string) *libghostty.ColorRGB {
		if v == "" {
			return nil
		}
		n, _ := strconv.ParseUint(strings.TrimPrefix(v, "#"), 16, 32)
		return &libghostty.ColorRGB{R: uint8(n >> 16), G: uint8(n >> 8), B: uint8(n)}
	}
	t := b.theme
	// Rex's built-in colours: terminals always answer OSC 10 and 11.
	if t.Foreground == "" {
		t.Foreground = "ffffff"
	}
	if t.Background == "" {
		t.Background = "282c34"
	}
	b.vt.SetColorForeground(rgb(t.Foreground))
	b.vt.SetColorBackground(rgb(t.Background))
	b.vt.SetColorCursor(rgb(t.Cursor))
	b.vt.SetColorPalette(nil)
	var palette *libghostty.Palette
	if len(t.Palette) > 0 {
		palette, _ = b.vt.ColorPaletteDefault()
		for _, e := range t.Palette {
			i, c, _ := strings.Cut(e, "=")
			n, _ := strconv.Atoi(i)
			palette[n] = *rgb(c)
		}
	}
	b.vt.SetColorPalette(palette)
}
