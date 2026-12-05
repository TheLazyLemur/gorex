package main

// places is a window's history of the panes it showed focused, as
// Navigate Back and Forward go through it: back the panes before here,
// the latest last, and forward those Navigate Back left, the next last.
type places struct {
	here          string
	back, forward []string
}

// maxPlaces is how many panes each way the history keeps.
const maxPlaces = 100

// notePlace takes the focused pane, in the window with the keyboard, as
// the place after the last one, unless it is the last one.
func (a *App) notePlace() {
	t := a.tab()
	if !a.focusedWin || t == nil || t.Focus == nil || t.Focus.Block == a.places.here {
		return
	}
	if a.places.here != "" {
		a.places.back = append(a.places.back, a.places.here)[max(0, len(a.places.back)+1-maxPlaces):]
		a.places.forward = nil
	}
	a.places.here = t.Focus.Block
}

// navigate goes to the pane before the focused one in any tab or session,
// back, or to the one Navigate Back left, as client.navigate.back and
// forward do; panes closed since are passed over.
func (a *App) navigate(back bool) {
	from, to := &a.places.back, &a.places.forward
	if !back {
		from, to = to, from
	}
	for len(*from) > 0 {
		block := (*from)[len(*from)-1]
		*from = (*from)[:len(*from)-1]
		if session, _ := a.world.whereIs(block); session == "" {
			continue
		}
		*to = append(*to, a.places.here)
		a.places.here = block
		a.goTo(block)
		return
	}
}
