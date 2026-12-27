package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// TestPointerInput clicks and scrolls in a pane whose program asked for
// the mouse in SGR's format, then pastes into it with bracketed paste on,
// and checks that the program read what the server encoded from the
// app's events: the clicked cell, a wheel row each, the paste bracketed.
func TestPointerInput(t *testing.T) {
	// given
	// ... a pane whose program turned on mouse reports, SGR's format and
	// bracketed paste, and writes what it reads, as cat -v shows it
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	p.term.Send([]byte(standinLine("raw", hexStep("\033[?1000h\033[?1006h\033[?2004hREADY\r\n"), "catv") + "\r"))
	waitFor(t, tt, "the program", func() bool { return strings.Contains(p.term.Text(), "\nREADY") })
	tt.Frame()
	b := p.bounds
	x, y := b.X+b.W/2, b.Y+b.H/2
	p.term.Select(&terminal.Span{EndCol: 3}, false)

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
	// ... the press and release name one cell, near the middle of the
	// screen, and the selection left from before is gone
	cols, rows := p.term.Size()
	col, _ := strconv.Atoi(m[1])
	row, _ := strconv.Atoi(m[2])
	if m[1] != m[3] || m[2] != m[4] || col < cols/2-3 || col > cols/2+3 || row < rows/2-3 || row > rows/2+3 {
		t.Errorf("reports %q on a screen of %dx%d", m[0], cols, rows)
	}
	if sel := p.term.SelectionText(); sel != "" {
		t.Errorf("selection %q after the program took a click", sel)
	}
}

// TestLargePaste pastes more than a message to the server holds, and checks
// that the program reads all of it, in order, and the connection stays.
func TestLargePaste(t *testing.T) {
	// given
	// ... a program that writes what it reads to a file, and a text over
	// 1 MiB, longer still as JSON
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	file := filepath.Join(testDir(t), "read")
	p.term.Send([]byte(standinLine("raw", "print", "READY", "cat", ">", `"`+file+`"`) + "\r"))
	read := func() string { b, _ := os.ReadFile(file); return string(b) }
	waitFor(t, tt, "the program", func() bool { return read() == "READY" })
	var text strings.Builder
	for i := range 150_000 {
		fmt.Fprintf(&text, "é<%d ", i)
	}

	// when
	// ... it is pasted
	p.term.Paste(text.String())
	waitFor(t, tt, "the paste", func() bool { return len(read()) >= len("READY")+text.Len() || closed(a.client) })

	// then
	// ... the program read it whole
	if got := read(); got != "READY"+text.String() || closed(a.client) {
		t.Errorf("read %d bytes of %d; connection lost: %v", len(got)-len("READY"), text.Len(), closed(a.client))
	}
}

// closed reports whether a client's connection is lost.
func closed(c *rex.Client) bool {
	select {
	case <-c.Closed():
		return true
	default:
		return false
	}
}

// catPane returns the focused pane once its program echoes what it reads,
// after printing line, and the size and place of the grid's cells: the
// input methods' caret is the cell at the start of the line after it.
func catPane(t *testing.T, a *App, tt *ui.Tester, line string) (p *Pane, cell, origin [2]float32) {
	t.Helper()
	p = a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	p.term.Send([]byte(standinLine(hexStep(line+"\nREADY\n"), "cat") + "\r"))
	waitFor(t, tt, "the program", func() bool { return strings.Contains(p.term.Text(), "\nREADY") })
	tt.Frame()
	caret, ok := tt.TextCaret()
	if !ok {
		t.Fatal("no caret for input methods")
	}
	return p, [2]float32{caret.W, caret.H}, [2]float32{caret.X, caret.Y}
}

// TestPasteWarning middle-clicks a pane whose program does not bracket
// pastes, with two lines on the clipboard, and checks that the app asks
// first, in Rex's words, and that Paste then pastes them.
func TestPasteWarning(t *testing.T) {
	// given
	// ... a program that echoes what it reads and brackets no pastes, and
	// two lines on the clipboard
	a, tt := newTestApp(t)
	p, cell, origin := catPane(t, a, tt, "")
	tt.SetClipboard("echo one\necho two")

	// when
	// ... the pane is middle-clicked, and Paste chosen
	tt.MiddleClickAt(origin[0]+cell[0], origin[1]+cell[1]/2)
	tt.Frame()
	asked := tt.HasText("Paste Unsafe Text?")
	readFirst := strings.Contains(p.term.Text(), "echo one")
	if err := tt.Click("Paste"); err != nil {
		t.Fatalf("%v; texts %q", err, tt.Texts())
	}
	waitFor(t, tt, "the paste", func() bool { return strings.Contains(p.term.Text(), "echo two") })

	// then
	// ... it asked before the program read anything
	if !asked || readFirst {
		t.Errorf("asked %v, read before the answer %v", asked, readFirst)
	}
}

// TestShiftClickExtends drags a selection over a word, then Shift-clicks
// further along the line, and checks that the selection grew from where
// the drag began.
func TestShiftClickExtends(t *testing.T) {
	// given
	// ... a line of letters, with b to d selected by a drag
	a, tt := newTestApp(t)
	p, cell, origin := catPane(t, a, tt, "abcdefghij")
	at := func(col float32) (float32, float32) {
		return origin[0] + col*cell[0], origin[1] - cell[1]*1.5
	}
	tt.Press(at(1.1))
	tt.Move(at(3.9))
	tt.Release(at(3.9))
	dragged := p.term.SelectionText()

	// when
	// ... g is Shift-clicked
	x, y := at(6.5)
	tt.ClickAtWith(ui.Shift, x, y)

	// then
	// ... b to g is selected
	if got := p.term.SelectionText(); dragged != "bcd" || got != "bcdefg" {
		t.Errorf("dragged %q, then %q after Shift-click", dragged, got)
	}
}

// TestDeadKey types a dead key and then e into a pane, and checks that
// the program reads the accented letter alone, not the dead key's own
// character before it, and that typing hid the pointer.
func TestDeadKey(t *testing.T) {
	// given
	// ... a program that echoes what it reads, the pointer shown
	a, tt := newTestApp(t)
	p, cell, origin := catPane(t, a, tt, "")
	tt.Move(origin[0]+cell[0], origin[1])

	// when
	// ... the apostrophe key, a dead key on a US International layout on
	// every system (Option-E is one only on macOS: Alt elsewhere is Meta),
	// then E, which ends its composition with é
	tt.DeadKey(0, ui.KeyQuote, "´")
	tt.TypeKey(0, ui.KeyE, "é")
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the line", func() bool { return strings.Count(p.term.Text(), "é") == 2 })

	// then
	// ... the line read is é alone, and the pointer is hidden
	if !strings.Contains(p.term.Text(), "READY\né\né") || !tt.PointerHidden() {
		t.Errorf("pointer hidden %v; screen %q", tt.PointerHidden(), p.term.Text())
	}
}

// TestInputSourcePerPane picks an input source in one pane and another in
// a second, and checks that each pane gets its own back as it takes the
// focus.
func TestInputSourcePerPane(t *testing.T) {
	// given
	// ... two panes, the first with the U.S. layout, the second with
	// Pinyin
	a, tt := newTestApp(t)
	first := a.tab().Focus
	a.split(false)
	second := a.tab().Focus
	tt.Frame()
	click := func(p *Pane) {
		tt.ClickAt(p.bounds.X+p.bounds.W/2, p.bounds.Y+p.bounds.H/2)
		tt.Frame()
	}
	click(first)
	tt.SetInputSource("com.apple.keylayout.US")
	click(second)
	tt.SetInputSource("com.apple.inputmethod.SCIM.ITABC")

	// when
	// ... the first pane is clicked, then the second
	click(first)
	inFirst := tt.InputSource()
	click(second)

	// then
	// ... each got its own
	if inFirst != "com.apple.keylayout.US" || tt.InputSource() != "com.apple.inputmethod.SCIM.ITABC" {
		t.Errorf("input source %q in the first pane, %q in the second", inFirst, tt.InputSource())
	}
}
