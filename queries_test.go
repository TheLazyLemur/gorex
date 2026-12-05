//go:build !windows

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
	tt.Type(`stty raw -echo; printf '\033[c\033]7501;?\007\033[5n'; exec cat -v`)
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

// TestAnswerPattern checks that what the pane's terminal answers queries
// with is told from what it types for keys, pastes and the mouse.
func TestAnswerPattern(t *testing.T) {
	// given
	// ... a terminal's answers, and what it sends for keys
	answers := []string{"\x1b[?62;22c", "\x1b[>1;10;0c", "\x1bP!|00000000\x1b\\", "\x1bP>|ghostty 1.2\x1b\\", "\x1b[0n", "\x1b[?997;1n",
		"\x1b[12;40R", "\x1b[?1;1;1R", "\x1b[?2004;2$y", "\x1b[?0u", "\x1b[8;24;80t", "\x1b]11;rgb:0000/0000/0000\x07",
		"\x1b]7501;?:states=idle\x07", "\x1bP1+r544E=78\x1b\\", "\x1b_Gi=1;OK\x1b\\"}
	keys := []string{"a", "\r", "\x1b", "\x1b[A", "\x1b[1;5A", "\x1b[3~", "\x1b[15;2~", "\x1bOP", "\x1b[Z", "\x1b[I", "\x1b[O",
		"\x1b[<0;3;4M", "\x1b[97;5u", "\x1b]", "\x1bP", "\x1b_", "\x1b[200~text\x1b[201~", "ls\r"}

	// when
	// ... each is matched
	var kept, dropped []string
	for _, s := range answers {
		kept = append(kept, keptBy(s)...)
	}
	for _, s := range keys {
		dropped = append(dropped, droppedBy(s)...)
	}

	// then
	// ... every answer is dropped and every key kept
	if len(kept) > 0 || len(dropped) > 0 {
		t.Errorf("answers kept %q, keys dropped %q", kept, dropped)
	}
}

// keptBy is s when the answer pattern keeps it.
func keptBy(s string) []string {
	if answer.MatchString(s) {
		return nil
	}
	return []string{s}
}

// droppedBy is s when the answer pattern drops it.
func droppedBy(s string) []string {
	if answer.MatchString(s) {
		return []string{s}
	}
	return nil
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
	tt.Type(`stty raw -echo; printf '\033]11;?\007\033[?996n\033[5n'; exec cat -v`)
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
