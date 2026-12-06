package main

import (
	"math"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

// printed runs a command in the focused pane's shell and waits for the
// text it ends with.
func printed(t *testing.T, a *App, tt *ui.Tester, command, last string) {
	t.Helper()
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Type(command)
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, last, func() bool { return strings.Contains(p.term.Text(), last) })
	tt.Frame()
}

// TestScrollActions checks that client.scroll.lines, client.scroll.pages
// (with the counts the user's init.lua binds), top and bottom scroll the
// focused pane's scrollback.
func TestScrollActions(t *testing.T) {
	// given
	// ... a pane with 300 lines of output, its view at the bottom
	a, tt := newTestApp(t)
	printed(t, a, tt, standinLine("seq", "300", "1"), "\n300\n")
	term := a.tab().Focus.term
	bottom, rows, _ := term.Viewport()

	// when
	// ... it scrolls back 5 lines, then half a page, then to the top, then to the bottom
	run(a, "client.scroll.lines", map[string]any{"count": -5.0})
	afterLines, _, _ := term.Viewport()
	run(a, "client.scroll.pages", map[string]any{"count": -0.5})
	afterPages, _, _ := term.Viewport()
	run(a, "client.scroll.top", nil)
	atTop, _, _ := term.Viewport()
	run(a, "client.scroll.bottom", nil)
	atBottom, _, _ := term.Viewport()

	// then
	// ... the view's first row moved by each
	half := int(math.Round(float64(rows) / 2))
	if afterLines != bottom-5 || afterPages != bottom-5-half || atTop != 0 || atBottom != bottom {
		t.Errorf("tops %d, %d, %d, %d; want %d, %d, 0, %d", afterLines, afterPages, atTop, atBottom, bottom-5, bottom-5-half, bottom)
	}
}

// TestFind checks that Find… looks for what is typed in the pane's
// scrollback, choosing the newest match, and that Find Next goes to the
// one before it, showing it.
func TestFind(t *testing.T) {
	// given
	// ... a pane with 200 lines of output, q1 to q200, which nothing else on the screen spells, and its find bar open
	a, tt := newTestApp(t)
	printed(t, a, tt, standinLine("lines", "200", "q"), "\nq200\n")
	term := a.tab().Focus.term
	run(a, "client.find.open", nil)
	tt.Frame()
	tt.Frame()

	// when
	// ... q17 is typed, then Find Next runs
	tt.Type("q17")
	tt.Frame()
	first := a.find.matches[a.find.cur]
	run(a, "client.find.next", nil)
	next := a.find.matches[a.find.cur]
	top, rows, _ := term.Viewport()

	// then
	// ... q17 and q170 to q179 match, q179 first, then q178, which shows
	firstText, _ := term.Line(first.Row)
	nextText, _ := term.Line(next.Row)
	if len(a.find.matches) != 11 || strings.TrimSpace(string(firstText)) != "q179" || strings.TrimSpace(string(nextText)) != "q178" || next.Row < top || next.Row >= top+rows {
		t.Errorf("%d matches, first %q, next %q at row %d, view %d+%d", len(a.find.matches), string(firstText), string(nextText), next.Row, top, rows)
	}
}

// markedPrompts is a command line that prints three prompts, P1 to P3,
// each marked with OSC 133 and followed by more output than a screen,
// then done.
func markedPrompts() string {
	var steps []string
	for _, p := range []string{"P1", "P2", "P3"} {
		steps = append(steps, hexStep("\033]133;A\007"+p+"\n"), "seq", "300", "1")
	}
	return standinLine(append(steps, hexStep("done\n"))...)
}

// TestPromptJumps checks that Jump to Previous and Next Prompt scroll the
// view to the prompts a shell marks with OSC 133.
func TestPromptJumps(t *testing.T) {
	// given
	// ... three marked prompts, each followed by more output than a screen
	a, tt := newTestApp(t)
	printed(t, a, tt, markedPrompts(), "\ndone\n")
	term := a.tab().Focus.term
	topLine := func() string {
		top, _, _ := term.Viewport()
		text, _ := term.Line(top)
		return strings.TrimSpace(string(text))
	}

	// when
	// ... it jumps back twice, then forward once
	run(a, "client.prompt.previous", nil)
	first := topLine()
	run(a, "client.prompt.previous", nil)
	second := topLine()
	run(a, "client.prompt.next", nil)
	third := topLine()

	// then
	// ... the view starts at P3, P2, then P3
	if first != "P3" || second != "P2" || third != "P3" {
		t.Errorf("top lines %q, %q, %q", first, second, third)
	}
}

// TestPromptJumpsRestored checks that an app attaching to a pane (as
// after the app restarts) jumps to the prompts marked before, which its
// terminal takes from the server's snapshot.
func TestPromptJumpsRestored(t *testing.T) {
	// given
	// ... three marked prompts printed, then a second app on the same server
	a, tt := newTestApp(t)
	printed(t, a, tt, markedPrompts(), "\ndone\n")
	b := newShared(dial(t)).newWindow("")
	bt := ui.NewTester(b.view, 1000, 620)
	waitFor(t, bt, "the restored pane", func() bool {
		return b.tab() != nil && b.tab().Focus.term != nil && strings.Contains(b.tab().Focus.term.Text(), "done")
	})
	term := b.tab().Focus.term

	// when
	// ... the second app jumps back twice
	run(b, "client.prompt.previous", nil)
	first, _, _ := term.Viewport()
	firstText, _ := term.Line(first)
	run(b, "client.prompt.previous", nil)
	second, _, _ := term.Viewport()
	secondText, _ := term.Line(second)

	// then
	// ... its view starts at P3, then P2
	if strings.TrimSpace(string(firstText)) != "P3" || strings.TrimSpace(string(secondText)) != "P2" {
		t.Errorf("top lines %q, %q", string(firstText), string(secondText))
	}
}

// TestCopyMode checks that copy mode's default keys move its cursor by
// rows and words, select and yank: k 0 w v e y copies the word after the
// first on the line above the cursor, and leaves copy mode.
func TestCopyMode(t *testing.T) {
	// given
	// ... a line of three words above the cursor, where a program waits (a shell's prompt would not be next below it in cmd.exe, which leaves a line empty first), the keymap loaded, and copy mode entered
	a, tt := newTestApp(t)
	printed(t, a, tt, standinLine(hexStep("alpha beta gamma\n"), "cat"), "alpha beta gamma")
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil })
	run(a, "pane.copy_mode.enter", nil)
	tt.Frame()

	// when
	// ... k 0 w v e y are pressed
	for _, k := range []ui.Key{ui.KeyK, ui.Key0, ui.KeyW, ui.KeyV, ui.KeyE, ui.KeyY} {
		tt.Key(0, k)
		tt.Frame()
	}

	// then
	// ... beta is on the clipboard, and copy mode is over
	if got := tt.Clipboard(); got != "beta" || a.copy != nil {
		t.Errorf("clipboard %q, copy mode %v", got, a.copy)
	}
}

// TestQuickLookShown checks that Quick Look reads what the pane shows,
// not its last screenful, once it is scrolled back.
func TestQuickLookShown(t *testing.T) {
	// given
	// ... a web link printed after 300 lines (the command not spelling it), and the view scrolled to the top, away from it
	a, tt := newTestApp(t)
	printed(t, a, tt, standinLine("seq", "300", "1", hexStep("https://example.com/x\n")), "\nhttps://example.com/x\n")
	run(a, "client.scroll.top", nil)

	// when
	// ... Quick Look runs
	run(a, "client.quick_look", nil)

	// then
	// ... a notice says there is nothing to preview
	if a.notice == nil || a.notice.title != "Nothing to preview" {
		t.Errorf("notice %+v", a.notice)
	}
}
