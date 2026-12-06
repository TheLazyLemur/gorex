package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// TestKeyOrder presses two bound keys quickly, the first running an
// action of the configuration file with client.action and the second a
// Lua function with client.key, while the first call is held before it
// is sent, and checks that the server runs them in the order pressed.
func TestKeyOrder(t *testing.T) {
	// given
	// ... an app whose configuration file binds ⌃E to an action and ⌃Y to a
	// function, each writing a letter to a file, and every client.action
	// held before it is sent until the client.key after it has had its
	// chance to go first
	release, keyChecked := make(chan struct{}), make(chan struct{})
	checked := sync.OnceFunc(func() { close(keyChecked) })
	guard := rex.CheckCall
	rex.CheckCall = func(c *rex.Client, method string, params json.RawMessage) error {
		switch method {
		case "client.action":
			<-release
		case "client.key":
			checked()
		}
		return guard(c, method, params)
	}
	t.Cleanup(func() { rex.CheckCall = guard })
	marks := ""
	a, tt := newConfiguredApp(t, func(dir string) string {
		marks = filepath.Join(dir, "marks")
		mark := func(s string) string {
			return `local f = io.open(` + strconv.Quote(marks) + `, "a") f:write("` + s + `") f:close()`
		}
		return `rex.action{ name = "mark_a", title = "Mark A", run = function(ctx, args) ` + mark("a") + ` end }
rex.bind("ctrl+e", "mark_a")
rex.bind("ctrl+y", function(ctx, ev) ` + mark("b") + ` return true end)
`
	})
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil })

	// when
	// ... ⌃E then ⌃Y are pressed, and the action is let go once the key's
	// call has been checked
	tt.Key(ui.Ctrl, ui.KeyE)
	tt.Frame()
	tt.Key(ui.Ctrl, ui.KeyY)
	tt.Frame()
	waitFor(t, tt, "the key's call", func() bool {
		select {
		case <-keyChecked:
			return true
		default:
			return false
		}
	})
	close(release)
	got := ""
	waitFor(t, tt, "both marks", func() bool { b, _ := os.ReadFile(marks); got = string(b); return len(got) == 2 })

	// then
	// ... the action ran before the function
	if got != "ab" {
		t.Errorf("marks %q, want ab", got)
	}
}

// TestTypedOrder presses a key bound to an action that types "a" into the
// focused pane, then types "x", while the action's call is held before it
// is sent, and checks that the pane gets them in the order pressed.
func TestTypedOrder(t *testing.T) {
	// given
	// ... an app whose configuration file binds ⌃E to an action typing a
	// into the focused pane, and every client.action held before it is
	// sent until what is typed after it has had its chance to go first
	release, typedChecked := make(chan struct{}), make(chan struct{})
	checked := sync.OnceFunc(func() { close(typedChecked) })
	guard := rex.CheckCall
	rex.CheckCall = func(c *rex.Client, method string, params json.RawMessage) error {
		switch method {
		case "client.action":
			<-release
		case "block.event", rex.TerminalCreator + ".write":
			checked()
		}
		return guard(c, method, params)
	}
	t.Cleanup(func() { rex.CheckCall = guard })
	a, tt := newConfiguredApp(t, func(string) string {
		return `rex.action{ name = "type_a", title = "Type A", run = function() rex.block.call("` + rex.TerminalCreator + `", "write", { data = "a" }) end }
rex.bind("ctrl+e", "type_a")
`
	})
	p := a.tab().Focus
	waitFor(t, tt, "the keymap and the shell", func() bool {
		return a.bound != nil && p.term != nil && strings.Contains(p.term.Text(), testShell.prompt)
	})

	// when
	// ... ⌃E is pressed, then x typed, and the action let go once what was
	// typed has been checked
	tt.TypeKey(ui.Ctrl, ui.KeyE, "")
	tt.Frame()
	tt.TypeKey(0, ui.KeyX, "x")
	tt.Frame()
	waitFor(t, tt, "the typed call", func() bool {
		select {
		case <-typedChecked:
			return true
		default:
			return false
		}
	})
	close(release)
	waitFor(t, tt, "both letters", func() bool { s := p.term.Text(); return strings.Contains(s, "ax") || strings.Contains(s, "xa") })

	// then
	// ... the pane got the action's a before the x
	// cmd.exe puts no space after its prompt.
	if s := p.term.Text(); !strings.Contains(s, testShell.prompt+" ax") && !strings.Contains(s, testShell.prompt+"ax") {
		t.Errorf("screen %q, want ax after the prompt", s)
	}
}

// TestFocusOrder presses a key bound to an action that notes the block it
// runs on, then focuses another pane, as a click does, while the action's
// call is held before it is sent, and checks that the action ran on the
// pane focused when its key was pressed.
func TestFocusOrder(t *testing.T) {
	// given
	// ... an app of two panes whose configuration file binds ⌃E to an
	// action noting its block, and every client.action held before it is
	// sent until the focus call after it has had its chance to go first
	focusChecked := make(chan struct{})
	checked := sync.OnceFunc(func() { close(focusChecked) })
	guard := rex.CheckCall
	rex.CheckCall = func(c *rex.Client, method string, params json.RawMessage) error {
		switch method {
		case "client.action":
			<-focusChecked
		case "session.focus_block":
			checked()
		}
		return guard(c, method, params)
	}
	t.Cleanup(func() { rex.CheckCall = guard })
	noted := ""
	a, tt := newConfiguredApp(t, func(dir string) string {
		noted = filepath.Join(dir, "noted")
		return `rex.action{ name = "note_block", title = "Note Block", run = function(ctx) local f = io.open(` + strconv.Quote(noted) + `, "w") f:write(ctx.block_id) f:close() end }
rex.bind("ctrl+e", "note_block")
`
	})
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil })
	a.split(false)
	pressedOn := a.tab().Focus
	other := a.tab().panes()[0]

	// when
	// ... ⌃E is pressed, then the other pane focused
	tt.TypeKey(ui.Ctrl, ui.KeyE, "")
	a.focus(other)
	got := ""
	waitFor(t, tt, "the note", func() bool { b, _ := os.ReadFile(noted); got = string(b); return got != "" })

	// then
	// ... the action ran on the pane focused when ⌃E was pressed
	if other == pressedOn || got != pressedOn.Block {
		t.Errorf("noted %s, want %s (the other pane %s)", got, pressedOn.Block, other.Block)
	}
}

// TestShowKeyHints checks that Show Key Hints bound inside a sequence
// lists the keys that can come next in it, one the window cannot send
// among them, though Show Key Sequence Hints is off, and that the
// sequence goes on waiting for them.
func TestShowKeyHints(t *testing.T) {
	// given
	// ... an app whose configuration file binds ⌃B then C, and ⌃B then the
	// Browser Back key by its place, to an action that opens a tab and ⌃B
	// then H to Show Key Hints, with key sequence hints off
	off := false
	prefs.KeyHints = &off
	t.Cleanup(func() { prefs.KeyHints = nil })
	a, tt := newConfiguredApp(t, func(string) string {
		return `rex.action{ name = "hinted_tab", title = "Hinted Tab", run = function() rex.client.queue("client.tab.new") end }
rex.bind("ctrl+b>c", "hinted_tab")
rex.bind("ctrl+b>[BrowserBack]", "hinted_tab")
rex.bind("ctrl+b>h", "client.key_hints.show")
`
	})
	waitFor(t, tt, "the keymap and the tab", func() bool { return a.bound != nil && len(a.tabs) == 1 })

	// when
	// ... ⌃B is pressed, then H, then C
	tt.TypeKey(ui.Ctrl, ui.KeyB, "")
	tt.Frame()
	hiddenBefore := !slices.Contains(tt.Texts(), "Hinted Tab")
	tt.TypeKey(0, ui.KeyH, "h")
	tt.Frame()
	tt.Frame()
	shown := slices.Contains(tt.Texts(), "Hinted Tab") && slices.Contains(tt.Texts(), "[BrowserBack]")
	tt.TypeKey(0, ui.KeyC, "c")
	waitFor(t, tt, "the second tab", func() bool { return len(a.tabs) == 2 })

	// then
	// ... the hints showed only after H, listing the action on both keys,
	// and C then ran it
	if !hiddenBefore || !shown || len(a.tabs) != 2 || slices.Contains(tt.Texts(), "Hinted Tab") {
		t.Errorf("hidden before H %v, shown after %v, %d tabs, texts at the end %q", hiddenBefore, shown, len(a.tabs), tt.Texts())
	}
}
