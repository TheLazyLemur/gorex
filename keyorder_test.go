package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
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

