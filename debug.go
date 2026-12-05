package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/egoist/mygo/plugins/terminal"
)

// debugHook lets a script drive the app while GOREX_DEBUG names a
// directory: each line of its file "do" is run in the front window, and
// "shot" captures that window into shot.png. "key" presses a key, spelt as
// a binding spells it, through the keymap; "view" writes the session's
// view into view.json, "text" the focused pane's screen into text.txt,
// "card" shows a tab's hover card, and "query" types into the palette;
// "state" writes into state.json what the app alone knows: the modes
// entered, the palette, the find bar, the tabs, the focused pane and its
// view of the scrollback.
// "import" imports a theme file, and "step NAME" moves a walkthrough to a
// step; "edit-theme light" or "dark" opens the open Settings window's
// theme editor on a copy of that theme, its extended palette on and shown.
// "link TEXT" ⌘-clicks the first TEXT on the focused pane's screen, and
// "preview TEXT" ⇧⌘-clicks it; what the app would open with the system,
// or show in Finder, it writes to opened.txt instead. "tear N" tears the
// Nth tab off into a window of its own, and "restore N" puts it back.
// "hosts add", "switch" or "remove" opens that host page of the palette,
// "enter" chooses what Return on those pages, or a question's, would, and
// "status" writes the window's banner and question into status.txt.
func (a *App) debugHook() {
	dir := os.Getenv("GOREX_DEBUG")
	if dir == "" {
		return
	}
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	logOpen := func(s string) {
		if f, err := os.OpenFile(filepath.Join(dir, "opened.txt"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			f.WriteString(s + "\n")
			f.Close()
		}
	}
	openExternal = func(u string) error { logOpen("open " + u); return nil }
	showInFolder = func(f string) { logOpen("show " + f) }
	go func() {
		for range time.Tick(150 * time.Millisecond) {
			req := filepath.Join(dir, "do")
			b, err := os.ReadFile(req)
			if err != nil {
				continue
			}
			os.Remove(req)
			for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				a.debug(dir, strings.TrimSpace(line))
			}
		}
	}()
}

func (a *App) debug(dir, line string) {
	verb, arg, _ := strings.Cut(line, " ")
	// Each line acts on the front window.
	if a = a.front(); a == nil || a.win == nil {
		return
	}
	win := a.win
	switch verb {
	case "shot":
		time.Sleep(100 * time.Millisecond)
		if png, err := win.CapturePage(); err == nil {
			name := "shot.png"
			if arg != "" {
				name = arg
			}
			os.WriteFile(filepath.Join(dir, name), png, 0o644)
		}
	case "settings":
		// "settings PAGE" shows a page of the open Settings window and
		// captures it into settings-PAGE.png.
		if w := a.settings; w != nil && w.win != nil {
			w.win.Focus()
			w.win.Update(func() { w.page = arg })
			time.Sleep(300 * time.Millisecond)
			if png, err := w.win.CapturePage(); err == nil {
				os.WriteFile(filepath.Join(dir, "settings-"+arg+".png"), png, 0o644)
			}
		}
	case "query":
		win.Update(func() { a.paletteQuery, a.paletteSel = arg, 0 })
	case "hosts":
		win.Update(func() {
			a.togglePalette(map[string]paletteKind{"add": paletteAddHost, "switch": paletteHosts, "remove": paletteRemoveHost}[arg])
		})
	case "enter":
		win.Update(func() {
			q := strings.ToLower(strings.TrimSpace(a.paletteQuery))
			match := func(s string) bool { return strings.Contains(strings.ToLower(s), q) }
			items := append(a.promptItems(match), a.remoteItems(match)...)
			a.paletteOpen = false
			switch {
			case a.promptIsText():
				a.answerPrompt(map[string]any{"text": a.paletteQuery})
			case len(items) > 0:
				items[min(a.paletteSel, len(items)-1)].run()
			}
		})
	case "status":
		win.Update(func() {
			s := "err: " + a.err + "\nprompt: " + a.promptHeader()
			if a.prompt != nil {
				s += "\nmessage: " + a.prompt.message
			}
			os.WriteFile(filepath.Join(dir, "status.txt"), []byte(s+"\n"), 0o644)
		})
	case "import":
		win.Update(func() { a.importThemeFile(arg) })
	case "edit-theme":
		if w := a.settings; w != nil && w.win != nil {
			w.win.Update(func() {
				t := themeOf(arg == "dark")
				t.ID, t.Name, t.PaletteGenerate = "", t.Name+" Copy", true
				w.edit(t, arg == "dark", true)
				w.editing.extended = true
			})
		}
	case "sleep":
		d, _ := time.ParseDuration(arg)
		time.Sleep(d)
	case "type":
		arg = strings.ReplaceAll(arg, `\r`, "\r")
		arg = strings.ReplaceAll(arg, `\e`, "\x1b")
		win.Update(func() {
			if t := a.tab(); t != nil && t.Focus != nil && t.Focus.term != nil {
				t.Focus.term.Send([]byte(arg))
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
			if t := a.tab(); t != nil && t.Focus != nil && t.Focus.term != nil {
				os.WriteFile(filepath.Join(dir, "text.txt"), []byte(t.Focus.term.Text()), 0o644)
			}
		})
	case "link", "preview":
		win.Update(func() {
			t := a.tab()
			if t == nil || t.Focus == nil || t.Focus.term == nil {
				return
			}
			top, rows, _ := t.Focus.term.Viewport()
			for r := range rows {
				text, _ := t.Focus.term.Line(top + r)
				if i := strings.Index(string(text), arg); i >= 0 {
					c := terminal.Click{Row: r, Shift: verb == "preview"}
					if strings.Contains(arg, "://") {
						c.URL = arg
					} else {
						c.Paths = terminal.PathsAt(text, len([]rune(string(text)[:i])))
					}
					a.clickLink(t.Focus, c)
					return
				}
			}
		})
	case "state":
		win.Update(func() {
			st := map[string]any{"session": a.session, "palette_open": a.paletteOpen, "palette": int(a.paletteFor),
				"find_open": a.findOpen(), "copy_mode": a.find != nil && a.find.copy, "renaming": a.renaming != nil,
				"settings_open": a.settings != nil, "full_screen": win.IsFullScreen(), "collapsed": a.collapsed,
				"tabs": len(a.tabs), "active": a.active, "windows": len(a.windows)}
			var modes []string
			for _, m := range a.entered {
				modes = append(modes, m.name)
			}
			st["modes"] = modes
			if t := a.tab(); t != nil {
				st["wid"], st["panes"] = t.WID, len(t.panes())
				if t.Focus != nil {
					st["focus"] = t.Focus.Block
					b := t.Focus.bounds
					st["bounds"] = []float32{b.X, b.Y, b.W, b.H}
					if t.Focus.term != nil {
						top, rows, total := t.Focus.term.Viewport()
						st["viewport"] = []int{top, rows, total}
					}
				}
			}
			b, _ := json.Marshal(st)
			os.WriteFile(filepath.Join(dir, "state.json"), b, 0o644)
		})
	case "view":
		var v json.RawMessage
		if a.client.Call("session.view", map[string]any{"session_id": a.session}, &v) == nil {
			os.WriteFile(filepath.Join(dir, "view.json"), v, 0o644)
		}
	case "size":
		var w, h int
		if _, err := fmtSscan(arg, &w, &h); err == nil {
			win.SetSize(w, h)
		}
	default:
		if act := actionNamed(verb); act != nil {
			a.run(act, nil)
		}
		switch verb {
		case "tab":
			win.Update(func() { a.selectTab(atoi(arg) - 1) })
		case "step":
			// It moves the focused walkthrough to a step, "-" the first.
			win.Update(func() {
				if t := a.tab(); t != nil && t.Focus != nil && t.Focus.walk != nil {
					a.goStep(t.Focus, strings.TrimPrefix(arg, "-"))
				}
			})
		case "focus":
			win.Update(func() {
				if t := a.tab(); t != nil {
					if ps := t.panes(); atoi(arg)-1 < len(ps) {
						a.focus(ps[atoi(arg)-1])
						a.focusReq = t.Focus
					}
				}
			})
		case "card":
			// It shows the tab's hover card, in the tab bar with the tabs
			// on top, as if the pointer rested on the tab for an hour.
			win.Update(func() {
				if i := atoi(arg) - 1; i >= 0 && i < len(a.tabs) {
					a.card.shown, a.card.lastOn = cardKey(a.session, a.tabs[i], !tabsOnTop()), time.Now().Add(time.Hour)
				}
			})
		case "name":
			win.Update(func() {
				if t := a.tab(); t != nil {
					a.setTabName(t, arg)
				}
			})
		case "tear":
			// It tears the tab off as a drag out of the window at its left
			// edge would; "restore" puts it back.
			win.Update(func() {
				if i := atoi(arg) - 1; i >= 0 && i < len(a.tabs) {
					a.tearOff(a.tabs[i], -40, 60)
				}
			})
		case "restore":
			// From a torn-off tab's window, it acts on the window it tore off from.
			win.Update(func() {
				w := a
				if from := a.tornFrom(); from != nil {
					w = from
				}
				if i := atoi(arg) - 1; i >= 0 && i < len(w.tabs) {
					w.restoreTorn(w.tabs[i].WID)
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

func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			n = n*10 + int(r-'0')
		}
	}
	return n
}

func fmtSscan(s string, w, h *int) (int, error) {
	a, b, _ := strings.Cut(s, " ")
	*w, *h = atoi(a), atoi(b)
	return 2, nil
}
