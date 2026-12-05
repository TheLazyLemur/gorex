package main

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestPointerInput clicks and scrolls in a pane whose program asked for
// the mouse in SGR's format, then pastes into it with bracketed paste on,
// and checks that the program read what the server encoded from the
// app's events: the clicked cell, a wheel row each, the paste bracketed.
func TestPointerInput(t *testing.T) {
	// given
	// ... a pane whose program turned on mouse reports, SGR's format and
	// bracketed paste, and whose terminal echoes what it reads
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	p.term.Send([]byte(`printf '\033[?1000h\033[?1006h\033[?2004hREADY\n'; exec cat` + "\r"))
	waitFor(t, tt, "the program", func() bool { return strings.Contains(p.term.Text(), "\nREADY") })
	tt.Frame()
	b := p.bounds
	x, y := b.X+b.W/2, b.Y+b.H/2

	// when
	// ... the middle of the pane is clicked, the wheel turned a notch down
	// there, and hi pasted
	tt.Press(x, y)
	tt.Release(x, y)
	tt.Scroll(x, y, 0, 40)
	p.term.Paste("hi")
	report := regexp.MustCompile(`\^\[\[<0;(\d+);(\d+)M\^\[\[<0;(\d+);(\d+)m(?:\^\[\[<65;\d+;\d+M)+\^\[\[200~hi\^\[\[201~`)
	var m []string
	waitFor(t, tt, "the reports", func() bool {
		m = report.FindStringSubmatch(strings.ReplaceAll(p.term.Text(), "\n", ""))
		return m != nil
	})

	// then
	// ... the press and release name one cell, near the middle of the screen
	cols, rows := p.term.Size()
	col, _ := strconv.Atoi(m[1])
	row, _ := strconv.Atoi(m[2])
	if m[1] != m[3] || m[2] != m[4] || col < cols/2-3 || col > cols/2+3 || row < rows/2-3 || row > rows/2+3 {
		t.Errorf("reports %q on a screen of %dx%d", m[0], cols, rows)
	}
}
