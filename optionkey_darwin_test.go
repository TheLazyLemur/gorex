package main

import (
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

// TestOptionKeySides checks that Option Key's Left Sends Alt, set while a
// pane runs, makes its left Option programs' Alt while the right one
// still types characters.
func TestOptionKeySides(t *testing.T) {
	// given
	// ... a pane running cat -v
	keepPrefs(t)
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Type("cat -v")
	tt.Key(0, ui.KeyEnter)

	// when
	// ... Left Sends Alt is chosen, then left Option and x, right Option and y (¥) are typed
	run(a, "client.setting.terminal.keyboard.option", map[string]any{"value": "left_sends_alt"})
	tt.Frame()
	tt.TypeKey(ui.Alt, ui.KeyX, "≈")
	tt.TypeKeyRightAlt(ui.Alt, ui.KeyY, "¥")
	tt.Key(0, ui.KeyEnter)

	// then
	// ... the line echoed and cat's show Escape and x, then the yen sign
	// without an Escape, and the left Option's ≈ nowhere
	waitFor(t, tt, "cat's line", func() bool {
		return strings.Count(p.term.Text(), "^[x¥") == 2 && !strings.Contains(p.term.Text(), "≈")
	})
}
