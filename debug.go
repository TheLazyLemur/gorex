package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/egoist/mygo/plugins/terminal"
)

// debugHook lets a script drive the app when GOREX_DEBUG names a
// directory: each line of the file do written there runs as a command
// (debug), and links open into opened.txt instead of the system.
func (a *App) debugHook() {
	dir := os.Getenv("GOREX_DEBUG")
	if dir == "" {
		return
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return
	}
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	note := func(line string) {
		f, err := os.OpenFile(filepath.Join(dir, "opened.txt"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return
		}
		defer f.Close()
		fmt.Fprintln(f, line)
	}
	openExternal = func(url string) error { note("open " + url); return nil }
	showInFolder = func(path string) { note("show " + path) }
	go func() {
		do := filepath.Join(dir, "do")
		for range time.Tick(150 * time.Millisecond) {
			data, err := os.ReadFile(do)
			if err != nil {
				continue
			}
			os.Remove(do)
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				a.debug(dir, strings.TrimSpace(line))
			}
		}
	}()
}

// debug runs one of debugHook's commands, a verb and its argument, on the
// front window. It runs on debugHook's goroutine: what touches the
// window's state goes through win.Update.
func (a *App) debug(dir, line string) {
	verb, arg, _ := strings.Cut(line, " ")
	a = a.front()
	if a == nil || a.win == nil {
		return
	}
	win := a.win
	write := func(name string, data []byte) { os.WriteFile(filepath.Join(dir, name), data, 0o644) }
	focused := func() *Pane {
		if t := a.tab(); t != nil {
			return t.Focus
		}
		return nil
	}
	switch verb {
	case "shot":
		time.Sleep(100 * time.Millisecond)
		name := arg
		if name == "" {
			name = "shot.png"
		}
		if png, err := win.CapturePage(); err == nil {
			write(name, png)
		}
	case "settings":
		sw := a.settings
		if sw == nil || sw.win == nil {
			return
		}
		sw.win.Focus()
		sw.win.Update(func() { sw.page = arg })
		time.Sleep(300 * time.Millisecond)
		if png, err := sw.win.CapturePage(); err == nil {
			write("settings-"+arg+".png", png)
		}
	case "query":
		win.Update(func() { a.paletteQuery, a.paletteSel = arg, 0 })
	case "hosts":
		kind := map[string]paletteKind{"add": paletteAddHost, "switch": paletteHosts, "remove": paletteRemoveHost}[arg]
		win.Update(func() { a.togglePalette(kind) })
	case "enter":
		// What Return does on the host pages or at a script's question.
		win.Update(func() {
			q := strings.ToLower(strings.TrimSpace(a.paletteQuery))
			match := func(s string) bool { return strings.Contains(strings.ToLower(s), q) }
			items := append(a.promptItems(match), a.remoteItems(match)...)
			a.paletteOpen = false
			switch {
			case a.promptIsText():
				a.answerPrompt(map[string]any{"text": a.paletteQuery})
			case len(items) > 0:
				items[max(0, min(a.paletteSel, len(items)-1))].run()
			}
		})
	case "status":
		win.Update(func() {
			s := "err: " + a.err + "\nprompt: " + a.promptHeader()
			if a.prompt != nil {
				s += "\nmessage: " + a.prompt.message
			}
			write("status.txt", []byte(s+"\n"))
		})
	case "import":
		win.Update(func() { a.importThemeFile(arg) })
	case "edit-theme":
		sw := a.settings
		if sw == nil || sw.win == nil {
			return
		}
		dark := arg == "dark"
		sw.win.Update(func() {
			th := themeOf(dark)
			th.ID, th.Name, th.PaletteGenerate = "", th.Name+" Copy", true
			sw.edit(th, dark, true)
			sw.editing.extended = true
		})
	case "sleep":
		d, _ := time.ParseDuration(arg)
		time.Sleep(d)
	case "type":
		text := strings.NewReplacer(`\r`, "\r", `\e`, "\x1b").Replace(arg)
		win.Update(func() {
			if p := focused(); p != nil && p.term != nil {
				p.term.Send([]byte(text))
			}
		})
	case "key":
		win.Update(func() {
			if mods, key, ok := uiKeyOf(arg); ok {
				a.press(combo{mods, key})
			}
		})
	case "text":
		win.Update(func() {
			if p := focused(); p != nil && p.term != nil {
				write("text.txt", []byte(p.term.Text()))
			}
		})
	case "link", "preview":
		win.Update(func() {
			p := focused()
			if p == nil || p.term == nil {
				return
			}
			top, rows, _ := p.term.Viewport()
			for r := range rows {
				runes, _ := p.term.Line(top + r)
				row := string(runes)
				i := strings.Index(row, arg)
				if i < 0 {
					continue
				}
				click := terminal.Click{Row: r, Shift: verb == "preview"}
				if strings.Contains(arg, "://") {
					click.URL = arg
				} else {
					// PathsAt counts runes, not bytes.
					click.Paths = terminal.PathsAt(runes, utf8.RuneCountInString(row[:i]))
				}
				a.clickLink(p, click)
				return
			}
		})
	case "state":
		win.Update(func() {
			var modes []string
			for _, m := range a.entered {
				modes = append(modes, m.name)
			}
			st := map[string]any{
				"session": a.session, "palette_open": a.paletteOpen, "palette": int(a.paletteFor),
				"find_open": a.findOpen(), "copy_mode": a.find != nil && a.find.copy, "renaming": a.renaming != nil,
				"settings_open": a.settings != nil, "full_screen": win.IsFullScreen(), "collapsed": a.collapsed,
				"tabs": len(a.tabs), "active": a.active, "windows": len(a.windows), "modes": modes,
			}
			if t := a.tab(); t != nil {
				st["wid"], st["panes"] = t.WID, len(t.panes())
				if p := t.Focus; p != nil {
					b := p.bounds
					st["focus"], st["bounds"] = p.Block, []float32{b.X, b.Y, b.W, b.H}
					if p.term != nil {
						top, rows, total := p.term.Viewport()
						st["viewport"] = []int{top, rows, total}
					}
				}
			}
			data, _ := json.Marshal(st)
			write("state.json", data)
		})
	case "view":
		var v json.RawMessage
		if a.client.Call("session.view", map[string]any{"session_id": a.session}, &v) == nil {
			write("view.json", v)
		}
	case "size":
		var w, h int
		if n, err := fmtSscan(arg, &w, &h); err == nil && n == 2 {
			win.SetSize(w, h)
		}
	default:
		if act := actionNamed(verb); act != nil {
			a.run(act, nil)
		}
		n := atoi(arg) - 1
		switch verb {
		case "tab":
			win.Update(func() { a.selectTab(n) })
		case "step":
			win.Update(func() {
				if p := focused(); p != nil && p.walk != nil {
					a.goStep(p, strings.TrimPrefix(arg, "-"))
				}
			})
		case "focus":
			win.Update(func() {
				if t := a.tab(); t != nil && n >= 0 && n < len(t.panes()) {
					a.focus(t.panes()[n])
					a.focusReq = t.Focus
				}
			})
		case "card":
			win.Update(func() {
				if n >= 0 && n < len(a.tabs) {
					// As if the pointer had rested on the tab for an hour.
					a.card.shown = cardKey(a.session, a.tabs[n], !tabsOnTop())
					a.card.lastOn = time.Now().Add(time.Hour)
				}
			})
		case "name":
			win.Update(func() {
				if t := a.tab(); t != nil {
					a.setTabName(t, arg)
				}
			})
		case "tear":
			win.Update(func() {
				if n >= 0 && n < len(a.tabs) {
					a.tearOff(a.tabs[n], -40, 60) // dragged out past the window's left edge
				}
			})
		case "restore":
			win.Update(func() {
				w := a
				if from := a.tornFrom(); from != nil {
					w = from
				}
				if n >= 0 && n < len(w.tabs) {
					w.restoreTorn(w.tabs[n].WID)
				}
			})
		case "close":
			win.Close()
		case "zoom":
			win.Update(func() {
				if win.IsMaximized() {
					win.Unmaximize()
				} else {
					win.Maximize()
				}
			})
		}
	}
}

// atoi is the decimal number s spells, 0 when it spells none.
func atoi(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0
	}
	return n
}

// fmtSscan reads two numbers separated by space from s into w and h,
// returning how many it read.
func fmtSscan(s string, w, h *int) (int, error) { return fmt.Sscan(s, w, h) }
