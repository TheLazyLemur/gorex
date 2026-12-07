package main

import (
	"strings"
	"testing"
)

// benchApp is an app whose keymap is the default one, as the server gives
// it: every default binding that has a key here.
func benchApp() *App {
	a := &App{shared: &shared{}, hostConn: &hostConn{}}
	for _, b := range bindings {
		if b.key() != "" {
			a.bound = append(a.bound, keyBinding{Keys: []string{b.key()}, Action: b.action, Args: b.args, Mode: b.mode})
		}
	}
	return a
}

// BenchmarkFirstKey measures one key label, as a tooltip or a header asks
// for on every frame: the cost the window pays some thirty times a frame.
func BenchmarkFirstKey(b *testing.B) {
	a := benchApp()
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		a.firstKey(actions[i%len(actions)].name)
		i++
	}
}

// BenchmarkFrame measures a frame of an idle window with two panes: what
// the app builds, and the garbage it leaves, each time the window redraws.
func BenchmarkFrame(b *testing.B) {
	a, tt := newTestApp(b)
	a.split(false)
	p := a.tab().Focus
	waitFor(b, tt, "the shell and the keymap", func() bool {
		return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) && a.bound != nil
	})
	b.ReportAllocs()
	for b.Loop() {
		tt.Frame()
	}
}

// BenchmarkThemeOf measures finding the chosen theme, the last of the
// built-in ones, as each pane and tile asks on every frame.
func BenchmarkThemeOf(b *testing.B) {
	all := builtIns()
	if len(all) == 0 {
		b.Skip("no built-in themes here")
	}
	id := themeIDOf(true)
	was := *id
	b.Cleanup(func() { *id = was })
	*id = all[len(all)-1].ID
	b.ReportAllocs()
	for b.Loop() {
		themeOf(true)
	}
}
