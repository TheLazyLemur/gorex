package main

import (
	"slices"

	"github.com/egoist/mygo/ui"
)

// listKeys moves the highlight of a list of n rows from sel by the keys
// Rex's lists share, pressed in e, the list's search field: the sidebar,
// the command palette and the quick switcher (Rex's RexShared.ListKeymap,
// its keys ListKey up, down, pageUp, pageDown, home and end; ⇧ extends,
// as ListMotion.extendUp and the rest; ⌃J and ⌃K with Vim Motions in List
// Search Fields, as its setting says). page is the rows a page holds. It
// returns where the highlight goes, whether the key extends the
// selection, and whether a list key was pressed at all.
// shortcut: Rex's own key for each motion is in its stripped code; these
// are the ListKey names. Half pages and counts wait for Rex's keys.
func listKeys(e ui.Element, sel, n, page int) (to int, extend, ok bool) {
	moves := []struct {
		key ui.Key
		to  int
	}{{ui.KeyDown, sel + 1}, {ui.KeyUp, sel - 1}, {ui.KeyPageDown, sel + page}, {ui.KeyPageUp, sel - page}, {ui.KeyHome, 0}, {ui.KeyEnd, n - 1}}
	for _, m := range moves {
		for _, mods := range []ui.Modifiers{0, ui.Shift} {
			if e.Shortcut(mods, m.key) {
				return min(max(m.to, 0), max(n-1, 0)), mods == ui.Shift, true
			}
		}
	}
	if on(prefs.ListVimMotions) {
		switch {
		case e.Shortcut(ui.Ctrl, ui.KeyJ):
			return min(sel+1, max(n-1, 0)), false, true
		case e.Shortcut(ui.Ctrl, ui.KeyK):
			return max(sel-1, 0), false, true
		}
	}
	return sel, false, false
}

// sideRow is a row of the sidebar the keys stop at, as Rex's
// SidebarNavigationStop: a tab, or in Activity a pane of it.
type sideRow struct {
	session, wid, block string
	selected            bool
}

// sideRowShown records a row as the sidebar draws it, in order, and
// reports whether the keys highlight it.
func (a *App) sideRowShown(r sideRow) bool {
	hi := a.sideKeys && len(a.sideRows) == a.sideHi
	a.sideRows = append(a.sideRows, r)
	return hi
}

// sidebarKeys moves the sidebar's highlight by the list keys pressed in
// the tab filter, in, which has the sidebar's keyboard, and opens the row
// highlighted on Return. A filter just focused highlights the tab shown,
// and one typed in its first match.
func (a *App) sidebarKeys(c *ui.Context, in ui.Element, focused bool) {
	rows := a.sideRows
	if focused {
		a.sideHi = max(0, slices.IndexFunc(rows, func(r sideRow) bool { return r.selected }))
	}
	if in.Changed() {
		a.sideHi, a.sideAnchored = 0, false
	}
	a.sideKeys, a.sideReveal = in.Focused(), false
	if to, extend, ok := listKeys(in, a.sideHi, len(rows), a.sidePage); ok && len(rows) > 0 {
		a.extendSidebar(rows, to, extend)
		a.sideHi, a.sideReveal = to, true
		c.Invalidate()
	}
	if in.Submitted() && a.sideHi < len(rows) {
		r := rows[a.sideHi]
		a.openTab(r.session, r.wid, r.block)
	}
}

// extendSidebar picks the tabs of the window's session from the anchor
// to the row to, to drag together as ⇧-click picks them, when extend;
// otherwise it lets the selection go, leaving the highlight alone.
func (a *App) extendSidebar(rows []sideRow, to int, extend bool) {
	if !extend {
		a.sideAnchored, a.picked = false, nil
		return
	}
	if !a.sideAnchored {
		a.sideAnchor, a.sideAnchored = a.sideHi, true
	}
	from := min(a.sideAnchor, len(rows)-1) // the rows may have changed since
	a.picked = map[string]bool{}
	for _, r := range rows[min(from, to) : max(from, to)+1] {
		if r.session == a.session && r.block == "" {
			a.picked[r.wid] = true
		}
	}
}
