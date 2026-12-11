package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"gorex/internal/agentskill"
)

// posted is what the tests' desktop was told: each notification shown,
// as its ID and body, each one taken back, the Dock badge's count, and
// each sound played, as its name and volume. Built-in Tailscale's
// notifications come from the goroutine that follows it, so posting holds
// postedMu, and a test reads what the Tailscale follower may post through
// shownNow.
var posted struct {
	shown, closed, sounds []string
	badge                 int
}

var postedMu sync.Mutex

func init() {
	desktop.show = func(id, _, body string, _ func()) {
		postedMu.Lock()
		defer postedMu.Unlock()
		posted.shown = append(posted.shown, id+" "+body)
	}
	desktop.close = func(id string) {
		postedMu.Lock()
		defer postedMu.Unlock()
		posted.closed = append(posted.closed, id)
	}
	desktop.badge = func(n int) {
		postedMu.Lock()
		defer postedMu.Unlock()
		posted.badge = n
	}
	desktop.sound = func(name string, volume float64) {
		postedMu.Lock()
		defer postedMu.Unlock()
		posted.sounds = append(posted.sounds, fmt.Sprint(name, " ", volume))
	}
}

// shownNow is the notifications shown so far.
func shownNow() []string {
	postedMu.Lock()
	defer postedMu.Unlock()
	return slices.Clone(posted.shown)
}

// inBackground has the app in the background, or back in front, for the
// rest of the test, and starts its desktop afresh.
func inBackground(t *testing.T, back bool) {
	t.Helper()
	appFocused = func(a *App) bool { return !back }
	t.Cleanup(func() { appFocused = func(a *App) bool { return a.win == nil || a.win.IsFocused() } })
	postedMu.Lock()
	defer postedMu.Unlock()
	posted.shown, posted.closed, posted.sounds, posted.badge = nil, nil, nil, 0
}

// report has the shell print OSC 7501 reports, each a report's body,
// one a command. The shell writes them itself, as a report is the work of
// the program that wrote it, which ends with it.
func report(p *Pane, reports ...string) {
	var b strings.Builder
	for _, r := range reports {
		b.WriteString(testShell.say("\033]7501;"+r+"\033\\") + "\r")
	}
	p.stream.Write([]byte(b.String()))
}

// printOut has p's shell run a program that writes text.
func printOut(p *Pane, text string) {
	p.stream.Write([]byte(standinLine(hexStep(text)) + "\r"))
}

// TestNotificationRules checks Rex's rules for agents' notifications: a
// sub-agent's state, a Done while a sub-agent works and a cancelled turn
// notify nothing, and a newer Done replaces the older.
func TestNotificationRules(t *testing.T) {
	// given
	// ... an app in the background, its pane's shell ready
	a, tt := newTestApp(t)
	inBackground(t, true)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })

	// when
	// ... the program works with a sub-agent that blocks, is done while the sub-agent works, is cancelled, then is done twice
	report(p, "state=working", "state=working:id=task", "state=blocked:id=task", "state=done:msg=ZWFybHk=", "state=clear:id=task",
		"state=working", "state=idle", "state=working", "state=done:msg=Zmlyc3Q=", "state=done:msg=c2Vjb25k")
	waitFor(t, tt, "the second Done", func() bool {
		return len(posted.shown) > 0 && strings.HasSuffix(posted.shown[len(posted.shown)-1], "second")
	})

	// then
	// ... only the two last Dones were notified, the second under the first's ID
	id := activityID(p.Block)
	if want := []string{id + " Done: first", id + " Done: second"}; !slices.Equal(posted.shown, want) {
		t.Errorf("notified %q, want %q", posted.shown, want)
	}
}

// TestNotificationCleared checks that a notification goes once its
// program moves on or its pane is seen, that a Done shows until its pane
// is seen, and that the Dock badge counts the tab meanwhile.
func TestNotificationCleared(t *testing.T) {
	// given
	// ... an app in the background whose program reported that it is blocked
	a, tt := newTestApp(t)
	inBackground(t, true)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	report(p, "state=blocked:kind=question")
	waitFor(t, tt, "the blocked notification", func() bool { return len(posted.shown) == 1 })

	// when
	// ... the program works on, then is done, then the app comes to the front
	report(p, "state=working", "state=done")
	waitFor(t, tt, "the Done notification", func() bool { return len(posted.shown) == 2 })
	tt.Frame()
	badged := posted.badge
	r, _ := a.world.blockStatus(p.Block)
	before := r.State
	inBackground(t, false)
	tt.Frame()

	// then
	// ... the blocked one went as the program moved on, the Done as the pane was seen, which it showed until then
	r, _ = a.world.blockStatus(p.Block)
	id := activityID(p.Block)
	if !slices.Contains(posted.closed, id) || badged != 1 || posted.badge != 0 || before != "done" || r.State != "idle" {
		t.Errorf("closed %q; badge %d then %d; state %s then %s", posted.closed, badged, posted.badge, before, r.State)
	}
}

// TestNoticeBanner checks that a desktop notification from a pane out of
// sight raises a notice named after its tab, which Dismiss Notice puts
// away, and counts on the Dock badge.
func TestNoticeBanner(t *testing.T) {
	// given
	// ... two tabs, the first named builds, the second selected
	a, tt := newTestApp(t)
	inBackground(t, false)
	first := a.tabs[0]
	p := first.Focus
	a.setTabName(first, "builds")
	a.newTab(testShell.dir)
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })

	// when
	// ... the first tab's program sends an OSC 9 notification, then Dismiss Notice runs
	printOut(p, "\033]9;tests passed\033\\")
	waitFor(t, tt, "the notice", func() bool { return shows(tt, "tests passed") })
	named := shows(tt, "builds")
	badged := posted.badge
	actionNamed("client.notice.dismiss").run(a, nil)
	tt.Frame()

	// then
	// ... the notice had the tab's name, the badge counted the tab, and the notice went
	if !named || badged != 1 || shows(tt, "tests passed") {
		t.Errorf("named %v, badge %d, texts %q", named, badged, tt.Texts())
	}
}

// TestInstallForAgents checks that Install Rex for Agents installs the
// skill into an agent found in the home, and says so.
func TestInstallForAgents(t *testing.T) {
	// given
	// ... a home of the test's, every agent's directory variable in it, Claude Code's directory there
	a, tt := newTestApp(t)
	home := t.TempDir()
	for _, v := range []string{"CODEX_HOME", "OPENCODE_CONFIG_DIR", "XDG_CONFIG_HOME", "PI_CODING_AGENT_DIR"} {
		t.Setenv(v, filepath.Join(home, strings.ToLower(v)))
	}
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(home, ".claude"))
	t.Setenv("PATH", home)
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	e, err := agentskill.ThisAccount()
	plan, _ := agentskill.Setup(e, agentskill.Options{DryRun: true})
	outside := slices.DeleteFunc(slices.Clone(plan.Steps), func(st agentskill.Step) bool { return strings.HasPrefix(st.Path, home+string(filepath.Separator)) || st.Path == "" })
	if err != nil || len(outside) > 0 {
		t.Fatalf("setup would write outside the test's home: %v %+v", err, outside)
	}

	// when
	// ... Install Rex for Agents runs
	actionNamed("client.agents.setup").run(a, nil)
	tt.Frame()

	// then
	// ... Claude Code has the skill, and a notice names it
	if _, err := os.Stat(filepath.Join(home, ".claude", "skills", "rex", "SKILL.md")); err != nil || !shows(tt, "Claude Code") {
		t.Errorf("skill: %v; texts %q", err, tt.Texts())
	}
}

// TestActivitySounds checks that a program that blocks plays its state's
// sound at Sound Volume, and one that works, whose state has no sound,
// plays none.
func TestActivitySounds(t *testing.T) {
	// given
	// ... an app in the background, its pane's shell ready, Sound Volume at half
	keepPrefs(t)
	a, tt := newTestApp(t)
	inBackground(t, true)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	run(a, "client.setting.notifications.activity.sound_volume", map[string]any{"value": float64(50)})

	// when
	// ... the program works, then blocks
	report(p, "state=working", "state=blocked")
	waitFor(t, tt, "the blocked notification", func() bool { return len(posted.shown) > 0 })

	// then
	// ... the attention sound played once, at half volume
	if !slices.Equal(posted.sounds, []string{"attention 50"}) {
		t.Errorf("sounds %q", posted.sounds)
	}
}
