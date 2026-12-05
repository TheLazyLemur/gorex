package main

import (
	"testing"
)

// The tests' login item: they never register the app's real one.
var loginItem struct{ on, needsApproval, opened bool }

func init() {
	openAtLogin = func() bool { return loginItem.on && !loginItem.needsApproval }
	setOpenAtLogin = func(v bool) error { loginItem.on = v; return nil }
	loginNeedsApproval = func() bool { return loginItem.on && loginItem.needsApproval }
	openLoginItems = func() error { loginItem.opened = true; return nil }
}

// TestLoginItemNeedsApproval checks that while macOS waits for approval,
// Open Rex at login shows on, a row says it needs approval, and its
// button opens Login Items.
func TestLoginItemNeedsApproval(t *testing.T) {
	// given
	// ... Open Rex at login turned on, macOS waiting for approval
	keepPrefs(t)
	t.Cleanup(func() { loginItem = struct{ on, needsApproval, opened bool }{} })
	a, _ := newTestApp(t)
	loginItem.needsApproval = true
	a.change(settingTitled("Open Rex at login"), true)
	st := openSettings(t, a)
	a.settings.page = "general"
	st.SetSize(860, 1200) // the page's foot in view
	st.Frame()

	// when
	// ... the row's button is clicked
	shown := shows(st, "Needs approval")
	if err := st.Click("Open Login Items"); err != nil {
		t.Fatal(err)
	}
	st.Frame()

	// then
	// ... the setting reads on, the row showed, and Login Items opened
	if on := settingTitled("Open Rex at login").get().(bool); !on || !shown || !loginItem.opened {
		t.Errorf("on %v, row shown %v, Login Items opened %v; texts %q", on, shown, loginItem.opened, st.Texts())
	}
}
