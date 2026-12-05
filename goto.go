package main

import (
	"fmt"
	"slices"
)

// goToItems are Go to Anything's rows, as Rex's lists them: every
// session of the server, under it its tabs, and the panes of a tab that
// has several, those match keeps. A row matches on its own name and its
// session's.
func (a *App) goToItems(match func(string) bool) []paletteItem {
	var items []paletteItem
	for _, ss := range a.worldSessions() {
		tabs, _ := a.sessionTabs(ss.ID)
		if match(ss.Label) {
			items = append(items, paletteItem{title: ss.Label, detail: fmt.Sprintf("%d tabs", len(tabs)), group: ss.Label, glyph: "layout-grid",
				run: func() { a.goToSession(ss.ID) }})
		}
		for _, t := range tabs {
			name, detail := t.label()
			if match(ss.Label + " " + name + " " + detail) {
				items = append(items, paletteItem{title: name, detail: detail, group: ss.Label, glyph: tabGlyph(t), tab: t,
					run: func() { a.openTab(ss.ID, t.WID, "") }})
			}
			if ps := t.panes(); len(ps) > 1 {
				for _, p := range ps {
					name, detail := p.label()
					if match(ss.Label + " " + name + " " + detail) {
						items = append(items, paletteItem{title: name, detail: detail, keys: "Pane", group: ss.Label, glyph: paneProgram(p).Glyph,
							run: func() { a.openTab(ss.ID, t.WID, p.Block) }})
					}
				}
			}
		}
	}
	return items
}

// tabGlyph is the glyph of a tab's focused pane's program.
func tabGlyph(t *Tab) string {
	if t.Focus == nil {
		return "terminal"
	}
	return paneProgram(t.Focus).Glyph
}

// activityItems are View Activity…'s rows: each pane whose program
// reports its status, grouped by priority as Activity is by default,
// those match keeps.
func (a *App) activityItems(match func(string) bool) []paletteItem {
	rows := a.activityRows(func(ss sessionInfo, p *Pane, r statusRecord) bool {
		name, detail := p.label()
		return match(ss.Label + " " + name + " " + detail + " " + r.say() + " " + r.App)
	})
	slices.SortStableFunc(rows, func(x, y activityRow) int { return rank(x.rec.State) - rank(y.rec.State) })
	var items []paletteItem
	for _, r := range rows {
		name, _ := r.pane.label()
		if r.rec.App != "" && r.pane.name == "" {
			name = r.rec.App
		}
		detail := r.rec.say()
		if detail == "" {
			detail = r.session.Label
		}
		items = append(items, paletteItem{title: name, detail: detail, keys: r.session.Label, group: states[rank(r.rec.State)].title, glyph: "activity",
			run: func() { a.openTab(r.session.ID, r.tab.WID, r.pane.Block) }})
	}
	return items
}
