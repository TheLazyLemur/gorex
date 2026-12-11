package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

// TestQueriesAnsweredOnce checks that a program's query to its terminal
// gets one answer, the server's, as in Rex: the pane's own terminal reads
// the query too, and must not answer it again.
func TestQueriesAnsweredOnce(t *testing.T) {
	// given
	// ... a pane at its shell's prompt
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell's prompt", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })

	// when
	// ... a program asks for the device attributes and the device status, then shows what it reads
	tt.Type(standinLine("raw", hexStep("\033[c\033]7501;?\007\033[5n"), "catv"))
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the status's answer", func() bool { return strings.Contains(p.term.Text(), "^[[0n") })
	tt.Type("x")
	waitFor(t, tt, "the typed x", func() bool { return strings.Contains(p.term.Text(), "nx") })

	// then
	// ... each query was answered once
	if text := p.term.Text(); strings.Count(text, "^[[?62;22c") != 1 || strings.Count(text, "^[[0n") != 1 || strings.Count(text, "^[]7501;") != 1 {
		t.Errorf("answers %q", text)
	}
}

// TestModifiedF3 presses Ctrl+F3 in a pane, and checks that the program
// reads it: xterm's legacy encoding of it, CSI 1;5 R, reads as a cursor
// position report, which the pane's own terminal must not keep from the
// program as an answer of its own.
func TestModifiedF3(t *testing.T) {
	// given
	// ... a program that writes what it reads, as cat -v shows it
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell's prompt", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Type(standinLine("raw", hexStep("READY\r\n"), "catv"))
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the program", func() bool { return strings.Contains(p.term.Text(), "\nREADY") })

	// when
	// ... Ctrl+F3 is pressed, then x typed
	tt.Key(ui.Ctrl, ui.KeyF3)
	tt.Type("x")
	waitFor(t, tt, "the typed x", func() bool {
		text := p.term.Text()
		return strings.Contains(text[strings.LastIndex(text, "READY"):], "x")
	})

	// then
	// ... the program read Ctrl+F3, as the server encodes it, before the x
	if text := p.term.Text(); !strings.Contains(text, "READY\n^[[13;5~x") {
		t.Errorf("screen %q", text)
	}
}

// TestColourQueries checks that a program asking for the terminal's
// colours hears the pane's, from the server, which the app gave them.
func TestColourQueries(t *testing.T) {
	// given
	// ... a pane at its shell's prompt, drawn light
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell's prompt", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })

	// when
	// ... a program asks for the background and the colour scheme
	tt.Type(standinLine("raw", hexStep("\033]11;?\007\033[?996n\033[5n"), "catv"))
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the status's answer", func() bool { return strings.Contains(p.term.Text(), "^[[0n") })

	// then
	// ... it hears the light theme's background, and light
	bg := ui.Hex(defaultTheme(false).Background)
	want := fmt.Sprintf("^[]11;rgb:%02x%02x/%02x%02x/%02x%02x^G^[[?997;2n^[[0n", bg.R, bg.R, bg.G, bg.G, bg.B, bg.B)
	if text := p.term.Text(); !strings.Contains(text, want) {
		t.Errorf("answers %q", text)
	}
}
