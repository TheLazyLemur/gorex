package main

import (
	"log"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"gorex/internal/agentskill"
)

// Programs get the user's attention as Rex's app has them do: a program
// that reports it is done, failed or blocked, a desktop notification
// (OSC 9, OSC 777) and the bell mark their tab, count on the Dock badge,
// and raise a notice in the app, or a system notification while the app
// is in the background. Rex's rules for program activity (story 109):
// - only the main program's records notify: the root record, or, where a
//   program reports none, a record with no parent; Claude Code reports
//   its session as the root and each sub-agent as a record of its own;
// - no Done while a sub-agent still works or waits, and none at all for a
//   cancelled or paused turn, which programs report as idle and as a
//   sub-agent's blocked;
// - a notification goes once its pane is seen, or once its record changes
//   or goes; a newer one from the same pane replaces it;
// - done and error records show until their pane is seen (story 73).
// Rex applies these in its app; the server sends only the records.

// desktop is the system's notifications and Dock badge, which tests
// replace.
var desktop = struct {
	show  func(id, title, body string, clicked func())
	close func(id string)
	badge func(n int)
	sound func(name string, volume float64)
}{
	show: func(id, title, body string, clicked func()) {
		n := mygo.NewNotification(mygo.NotificationOptions{ID: id, Title: title, Body: body})
		n.OnClick(clicked)
		go func() {
			if err := n.Show(); err != nil {
				log.Printf("notification: %v", err)
			}
		}()
	},
	close: func(id string) { mygo.NewNotification(mygo.NotificationOptions{ID: id}).Close() },
	badge: func(n int) { mygo.App.SetBadgeCount(n) },
	sound: func(name string, volume float64) {
		if err := mygo.Shell.PlaySound(soundWAV(name, volume)); err != nil {
			log.Printf("sound: %v", err)
		}
	},
}

// appFocused reports whether a window has the keyboard in the app in
// front; tests replace it.
var appFocused = func(a *App) bool { return a.win == nil || a.win.IsFocused() }

// The IDs of a pane's notifications: its program's activity, and what
// its programs sent.
func activityID(block string) string { return "program-activity." + block }
func terminalID(block string) string { return "terminal-notification." + block }

// noticeFor is how long a notice shows, unless the pointer is on it.
const noticeFor = 6 * time.Second

// notice is a banner in the window: what a program asks the user to
// look at, or what the app has to say, which Dismiss Notice puts away.
type notice struct {
	block       string
	title, body string
	rec         *statusRecord
	until       time.Time
	// button names what run does, as Show in Finder on a copy opened.
	button string
	run    func()
}

// isMain reports whether a record is its program's own rather than a
// sub-agent's or a task's: the root record, or one with no parent where
// the block has no root record.
func isMain(id string, recs map[string]statusRecord) bool {
	if id == "" {
		return true
	}
	_, root := recs[""]
	return !root && !strings.Contains(id, "/")
}

// announces reports whether a main record r, which replaced old (had
// tells whether there was one), asks for the user: it turned done,
// failed or blocked, or a newer Done says something new.
func announces(r, old statusRecord, had bool) bool {
	if r.State != "done" && r.State != "error" && r.State != "blocked" {
		return false
	}
	return !had || old.State != r.State || r.State == "done" && (old.Msg != r.Msg || old.Title != r.Title)
}

// subAgentsRun reports whether a record other than the main program's
// is working or blocked.
func subAgentsRun(recs map[string]statusRecord) bool {
	for id, r := range recs {
		if !isMain(id, recs) && (r.State == "working" || r.State == "blocked") {
			return true
		}
	}
	return false
}

// statusNews takes the records applyStatus set and removed into what the
// user hears, under w.mu: the record to announce, if any, and whether the
// one announced before moved on.
func (w *world) statusNews(block string, recs, before map[string]statusRecord, set []statusRecord, removed []string) (news *statusRecord, withdraw bool) {
	announced, was := w.announced[block]
	for _, r := range set {
		old, had := before[r.ID]
		if was && announced == r.ID && (!had || old.State != r.State) {
			withdraw = true
		}
		if isMain(r.ID, recs) && announces(r, old, had) && !(r.State == "done" && subAgentsRun(recs)) {
			news = &r
		}
	}
	for _, id := range removed {
		if old, ok := before[id]; ok && (old.State == "working" || old.State == "blocked") {
			w.workEnded[block] = time.Now()
		}
		if was && announced == id {
			withdraw = true
		}
	}
	if withdraw {
		delete(w.announced, block)
	}
	if news != nil {
		w.announced[block] = news.ID
	}
	return news, withdraw
}

// reportedWork reports whether a program of the block reported work in
// the last few seconds, or still does: its exit is its records' to tell.
func (w *world) reportedWork(block string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.status[block]) > 0 || time.Since(w.workEnded[block]) < 5*time.Second
}

// markSeen notes that the user saw a pane, and so its program's done and
// error records so far, reporting whether that saw any not seen before.
func (w *world) markSeen(block string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	latest := w.seen[block]
	for _, r := range w.status[block] {
		if (r.State == "done" || r.State == "error") && r.UpdatedAt.After(latest) {
			latest = r.UpdatedAt
		}
	}
	if !latest.After(w.seen[block]) {
		return false
	}
	w.seen[block] = latest
	return true
}

// whereIs finds the session and tab of a block.
func (w *world) whereIs(block string) (session, wid string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for id, v := range w.views {
		for _, win := range v.Windows {
			for _, l := range win.Layers {
				for _, b := range l.Blocks {
					if string(b.BlockID) == block {
						return id, string(win.WindowID)
					}
				}
			}
		}
	}
	return "", ""
}

// tellStatus has the front window announce a record, or withdraw what
// it announced of the block.
func (s *shared) tellStatus(block string, news *statusRecord, withdraw bool) {
	w := s.front()
	if w == nil {
		return
	}
	w.update(func() {
		if withdraw {
			s.withdraw(block, activityID(block))
		}
		if news != nil {
			w.announce(block, news, "", "")
		}
	})
}

// withdraw takes back a notification of a block's, and its notice in
// every window, on the main thread.
func (s *shared) withdraw(block, id string) {
	desktop.close(id)
	s.winMu.Lock()
	ws := slices.Clone(s.windows)
	s.winMu.Unlock()
	for _, w := range ws {
		if n := w.notice; n != nil && n.block == block && (n.rec != nil) == (id == activityID(block)) {
			w.notice = nil
		}
	}
}

// sees reports whether the user is looking at a pane: the focused pane
// of the selected tab, in the window with the keyboard.
func (a *App) sees(block string) bool {
	t := a.tab()
	return a.focusedWin && t != nil && t.Focus != nil && t.Focus.Block == block
}

// announce tells the user what a pane asks of them, a record of its
// program's or else a notification it sent: a notice while the app is
// in front, a system notification while it is not. A pane the user is
// looking at, and a muted tab, say nothing.
func (a *App) announce(block string, rec *statusRecord, title, body string) {
	session, wid := a.world.whereIs(block)
	if muted(wid) || a.sees(block) || rec != nil && !statusOf(rec.State).Enabled {
		return
	}
	if p := a.panes[block]; p != nil && rec == nil {
		p.attention = true
	}
	if rec != nil && sounds(rec.State) {
		desktop.sound(statusOf(rec.State).SoundName, num(prefs.SoundVolume, 100))
	}
	name := a.paneName(session, block)
	id := terminalID(block)
	if rec != nil {
		id, title, body = activityID(block), name, states[rank(rec.State)].title
		if say := rec.say(); say != "" {
			body += ": " + say
		}
	} else if title == "" {
		// Rex's app names a notification without a title after its tab.
		title = name
	}
	if !a.focusedWin {
		if rec != nil && !notifies(rec.State) {
			return
		}
		s := a.shared
		desktop.show(id, title, body, func() {
			if w := s.front(); w != nil {
				w.update(func() { w.goTo(block) })
			}
		})
		return
	}
	a.notice = &notice{block: block, title: title, body: body, rec: rec, until: time.Now().Add(noticeFor)}
	time.AfterFunc(noticeFor, func() { a.update(func() {}) })
}

// paneName is what the sidebar calls a pane's tab, else the app's name.
func (a *App) paneName(session, block string) string {
	tabs, _ := a.sessionTabs(session)
	for _, t := range tabs {
		if slices.ContainsFunc(t.panes(), func(p *Pane) bool { return p.Block == block }) {
			if name, _ := t.label(); name != "" {
				return name
			}
		}
	}
	return "GoRex"
}

// goTo shows a pane and brings its window to the front.
func (a *App) goTo(block string) {
	if session, wid := a.world.whereIs(block); session != "" {
		a.openTab(session, wid, block)
	}
	if a.win != nil {
		a.win.Show()
		a.win.Focus()
	}
}

// desktopNotification takes a notification a program sent, on the
// client's goroutine, to the front window.
func (s *shared) desktopNotification(block, title, body string) {
	if w := s.front(); w != nil && on(prefs.TerminalNotices) {
		w.update(func() { w.announce(block, nil, title, body) })
	}
}

// seeFocused takes the pane the user is looking at as seen: its done and
// error records stop showing, and its notifications go.
func (a *App) seeFocused() {
	t := a.tab()
	if !a.focusedWin || t == nil || t.Focus == nil {
		a.seenNow = nil
		return
	}
	block := t.Focus.Block
	if a.notice != nil && a.notice.block == block {
		a.notice = nil
	}
	if a.world.markSeen(block) {
		a.world.mu.Lock()
		prefs.Seen = maps.Clone(a.world.seen)
		a.world.mu.Unlock()
		saveSettings()
	}
	if !a.seenNow[block] {
		desktop.close(activityID(block))
		desktop.close(terminalID(block))
	}
	a.seenNow = map[string]bool{block: true}
}

// attentionCount is how many tabs of every session need the user: a
// program blocked, failed or done and not yet seen, a bell or
// notification out of sight, or a pane marked unread, muted tabs left
// out. The Dock badge shows it.
func (a *App) attentionCount() int {
	n := 0
	for _, ss := range a.worldSessions() {
		tabs, _ := a.sessionTabs(ss.ID)
		for _, t := range tabs {
			if muted(t.WID) {
				continue
			}
			if r, ok := a.world.tabStatus(t); ok && rank(r.State) <= rank("done") && onDock(r.State) || t.unread() || t.attention() {
				n++
			}
		}
	}
	return n
}

// badge shows on the Dock how many tabs need the user.
func (a *App) badge() {
	n := a.attentionCount()
	if !on(prefs.ActivityDockBadge) {
		n = 0
	}
	if n != a.badged {
		a.badged = n
		desktop.badge(n)
	}
}

// dismissNotice puts away the window's notice, else what went wrong.
func (a *App) dismissNotice() {
	if a.notice != nil {
		a.notice = nil
		return
	}
	a.err = ""
}

// noticeBanner shows the window's notice at its top, until it is seen,
// dismissed or its time is up, longer while the pointer is on it. A click
// goes to the pane it came from.
func (a *App) noticeBanner(c *ui.Context, k *colors) {
	n := a.notice
	if n == nil {
		return
	}
	if time.Now().After(n.until) {
		a.notice = nil
		return
	}
	ui.Overlay(c, func() {
		// Notification Position places it.
		vert, side, _ := strings.Cut(noticePosition(), "_")
		place := ui.Row(c).Absolute().Left(12).Right(12).Justify(map[string]ui.Align{"left": ui.Start, "center": ui.Center, "right": ui.End}[side]).PassThrough()
		if vert == "top" {
			place.Top(titleH + 6)
		} else {
			place.Bottom(12)
		}
		place.Children(func() {
			row := ui.Row(c).Gap(10).Padding(8, 10, 8, 12).Radius(12).Background(k.panel).Border(1, k.panelBorder).
				Shadow(0, 8, 24, 0, k.shadowFocused).AlignItems(ui.Center).Cursor(ui.CursorPointer).Role(ui.RoleButton).Label("Notice")
			row.Children(func() {
				switch {
				case n.rec != nil:
					statusIcon(c, k, *n.rec, 15)
				case n.block != "":
					ui.Icon(c, icon("bell")).Size(15, 15).TextColor(k.attention)
				default:
					ui.Icon(c, icon("circle-check")).Size(15, 15).TextColor(k.busy)
				}
				ui.Column(c).Gap(2).MaxWidth(480).Children(func() {
					ui.Text(c, n.title).FontSize(12.5).FontWeight(650).TextColor(k.text).SingleLine().Ellipsis("…")
					if n.body != "" {
						ui.Text(c, n.body).FontSize(12).TextColor(k.textFaint).SingleLine().Ellipsis("…")
					}
				})
				if n.button != "" && ui.Button(c, n.button).Clicked() {
					a.notice = nil
					a.later(c, n.run)
				}
				if iconButton(c, k, "x", "Dismiss Notice", 22, 14).Tooltip(a.tip("Dismiss Notice", "client.notice.dismiss")).Clicked() {
					a.notice = nil
				}
			})
			if row.Hovered() {
				n.until = time.Now().Add(2 * time.Second)
				time.AfterFunc(2*time.Second, func() { a.update(func() {}) })
			}
			if row.Clicked() && a.notice == n {
				a.notice = nil
				a.later(c, func() { a.goTo(n.block) })
			}
		})
	})
}

// installForAgents installs GoRex's skill and hook into the agents found
// in the account's home, as Rex's Install Rex for Agents runs rex skill
// setup, and says what it did in a notice.
func (a *App) installForAgents() {
	e, err := agentskill.ThisAccount()
	var r agentskill.Result
	if err == nil {
		r, err = agentskill.Setup(e, agentskill.Options{})
	}
	if err != nil {
		a.err = "Install Rex for Agents: " + err.Error()
		return
	}
	done, err := stepsDone(r)
	if err != nil {
		a.err = "Install Rex for Agents: " + err.Error()
		return
	}
	a.say("Installed for agents", strings.Join(done, ", "))
}

// say tells the user what an action did, in a notice.
func (a *App) say(title, body string) {
	a.notice = &notice{title: title, body: body, until: time.Now().Add(noticeFor)}
	time.AfterFunc(noticeFor, func() { a.update(func() {}) })
}
