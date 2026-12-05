package main

import (
	"strings"
	"testing"
)

// TestCloseConfirmation checks that closing a pane whose program reports
// that it works asks first, in Rex's words, that close shortcuts pressed
// while it asks close nothing, and that Close then closes the pane.
func TestCloseConfirmation(t *testing.T) {
	// given
	// ... a tab of two panes, the focused one's program working
	a, tt := newTestApp(t)
	closed := false
	a.closeWindow = func() { closed = true }
	a.split(false)
	tab := a.tab()
	p := tab.Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	report(p, "state=working")
	waitFor(t, tt, "the working record", func() bool { r, _ := a.world.blockStatus(p.Block); return r.State == "working" })

	// when
	// ... Close is chosen, then Close and Close Window again while it asks
	actionNamed("client.close").run(a, nil)
	tt.Frame()
	actionNamed("client.close").run(a, nil)
	actionNamed("client.window.close").run(a, nil)
	tt.Frame()
	asked := tt.HasText("Did you mean to close this pane?") && tt.HasText("is still working")
	panesWhileAsked := len(tab.panes())
	if err := tt.Click("Close"); err != nil {
		t.Fatalf("%v; texts %q", err, tt.Texts())
	}
	waitFor(t, tt, "the pane to close", func() bool { return len(a.tab().panes()) == 1 })

	// then
	// ... it asked, kept both panes and the window meanwhile, and Close closed the working pane alone
	if !asked || panesWhileAsked != 2 || closed || a.tab().panes()[0] == p {
		t.Errorf("asked %v, %d panes while asked, window closed %v", asked, panesWhileAsked, closed)
	}
}
