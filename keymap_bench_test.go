package main

import (
	"runtime"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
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

// BenchmarkFrame measures a frame of the window, what the app builds and
// the garbage it leaves each time the window redraws: idle with two panes;
// with four tabs, one working and one blocked, under a built-in theme; and
// with a pane's program printing without end.
func BenchmarkFrame(b *testing.B) {
	ready := func(b *testing.B) (*App, *ui.Tester, *Pane) {
		a, tt := newTestApp(b)
		a.split(false)
		p := a.tab().Focus
		waitFor(b, tt, "the shell and the keymap", func() bool {
			return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) && a.bound != nil
		})
		return a, tt, p
	}
	frames := func(b *testing.B, tt *ui.Tester) {
		b.ReportAllocs()
		for b.Loop() {
			tt.Frame()
		}
	}
	b.Run("idle", func(b *testing.B) {
		_, tt, _ := ready(b)
		frames(b, tt)
	})
	b.Run("tabs", func(b *testing.B) {
		a, tt, _ := ready(b)
		if all := builtIns(); len(all) > 0 {
			id := themeIDOf(true)
			was := *id
			b.Cleanup(func() { *id = was })
			*id = all[len(all)-1].ID
		}
		namedTabs(b, a, tt, "one", "two", "three", "four")
		for i, state := range []string{"state=working", "state=blocked"} {
			p := a.tabs[i+1].Focus
			waitFor(b, tt, "a tab's shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
			report(p, state)
		}
		waitFor(b, tt, "the working and the blocked tab", func() bool {
			_, w := tt.Find("Working")
			return w && a.wantsAttention()
		})
		frames(b, tt)
	})
	b.Run("printing", func(b *testing.B) {
		if runtime.GOOS == "windows" {
			b.Skip("needs sh")
		}
		_, tt, p := ready(b)
		p.stream.Write([]byte("while :; do echo 'the quick brown fox jumps over the lazy dog 0123456789'; done\r"))
		waitFor(b, tt, "the output", func() bool { return strings.Count(p.term.Text(), "lazy dog") > 5 })
		frames(b, tt)
	})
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
