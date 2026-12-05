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

// TestOptionKeyAutomatic checks that Option Key's Automatic makes Option
// programs' Alt with the US keyboard layout, and has it type characters
// with others.
func TestOptionKeyAutomatic(t *testing.T) {
	// given
	// ... a pane running cat -v, with a German keyboard layout
	keepPrefs(t)
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.SetInputSource("com.apple.keylayout.German")
	tt.Type("cat -v")
	tt.Key(0, ui.KeyEnter)
	tt.Frame()

	// when
	// ... Option and l (@) are typed, then, with the US layout, Option and x
	tt.TypeKey(ui.Alt, ui.KeyL, "@")
	tt.SetInputSource("com.apple.keylayout.US")
	tt.Frame()
	tt.TypeKey(ui.Alt, ui.KeyX, "≈")
	tt.Key(0, ui.KeyEnter)

	// then
	// ... cat shows the German layout's @, then Escape and x
	waitFor(t, tt, "cat's line", func() bool { return strings.Count(p.term.Text(), "@^[x") == 2 })
}
