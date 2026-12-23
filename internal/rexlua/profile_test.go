package rexlua

import (
	"bytes"
	gocontext "context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// TestProfileShowsTheSlowLineFirst runs the example of Rex's docs, whose
// line 5 makes a new string for each character: Rex gave it 76% to 93%
// of the samples.
func TestProfileShowsTheSlowLineFirst(t *testing.T) {
	// given
	// ... the docs' slow.lua, which returns what its profile found
	src := `-- slow.lua
local function strip(text)
  local out = ""
  for c in text:gmatch("%S") do
    out = out .. c
  end
  return out
end

rex.profile.start()
for i = 1, 2 do
  strip(string.rep("make test ", 5000))
end
local p = rex.profile.stop()
return { line = p.lines[1].line, share = p.lines[1].samples / p.samples, fn = p.functions[1].name, text = tostring(p) }`
	s := NewScript(ScriptOptions{Source: []byte(src), Name: "slow.lua", Host: benchHost{}, Err: io.Discard})
	defer s.Close()

	// when
	// ... it runs
	res, err := s.Run()

	// then
	// ... line 5, in strip, comes first, with most of the samples
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Line  int
		Share float64
		Fn    string
		Text  string
	}
	if err := json.Unmarshal(res, &got); err != nil {
		t.Fatal(err)
	}
	if got.Line != 5 || got.Share < 0.6 || got.Fn != "strip" {
		t.Errorf("first line %d with %.0f%% in %q, want line 5 with 60%% or more in strip:\n%s", got.Line, got.Share*100, got.Fn, got.Text)
	}
	if !regexp.MustCompile(`^\d+ samples in \d+\.\d\d s, each for 1 ms\n *\d+\.\d% +\d+\.\d ms  slow\.lua:5(\n|$)`).MatchString(got.Text) {
		t.Errorf("printed\n%s\nwant the totals, then slow.lua:5", got.Text)
	}
}

// TestProfileLeavesOutWaits checks that time in rex.sleep takes no
// samples, below pcall and in a coroutine too, as Rex's took one for
// 300 ms.
func TestProfileLeavesOutWaits(t *testing.T) {
	// given
	// ... a script that sleeps while a profile runs
	src := `rex.profile.start()
rex.sleep(0.1)
pcall(function() rex.sleep(0.1) end)
coroutine.wrap(function() rex.sleep(0.1) end)()
return rex.profile.stop().samples`
	s := NewScript(ScriptOptions{Source: []byte(src), Name: "t.lua", Host: benchHost{}, Err: io.Discard})
	defer s.Close()

	// when
	// ... it runs
	res, err := s.Run()

	// then
	// ... hardly a sample was taken
	if err != nil {
		t.Fatal(err)
	}
	var samples int
	if err := json.Unmarshal(res, &samples); err != nil || samples > 10 {
		t.Errorf("%s samples (%v), want 10 at most", res, err)
	}
}

// TestProfileStartedByATailCall checks that a loop that calls no Go
// function is sampled when the profile was started by a tail call, as
// Rex samples it.
func TestProfileStartedByATailCall(t *testing.T) {
	// given
	// ... a script whose own function starts the profile
	src := `local function begin() return rex.profile.start() end
begin()
local x = 0
for i = 1, 5e6 do x = x + i end
local p = rex.profile.stop()
return p.lines[1] and p.lines[1].line or 0`
	s := NewScript(ScriptOptions{Source: []byte(src), Name: "t.lua", Host: benchHost{}, Err: io.Discard})
	defer s.Close()

	// when
	// ... it runs
	res, err := s.Run()

	// then
	// ... the loop's line comes first
	if err != nil || string(res) != "4" {
		t.Errorf("first line %s, %v; want 4", res, err)
	}
}

// TestProfileOfAnActionThatSleeps checks that a profile an action starts
// takes no samples while the action sleeps, but of the other actions that
// run meanwhile, as Rex's does.
func TestProfileOfAnActionThatSleeps(t *testing.T) {
	// given
	// ... an action that sleeps while its profile runs, until another has
	// ... worked, which waits for the profile
	c := loadPausing(t, `rex.action{ name = "sleeper", title = "Sleeper", run = function()
  rex.profile.start()
  started = true
  rex.sleep(0.3)
  while not worked do rex.sleep(0.05) end
  local p = rex.profile.stop()
  local first = p.lines[1] or { samples = 0 }
  return { line = first.line, rest = p.samples - first.samples }
end }
rex.action{ name = "busy", title = "Busy", run = function()
  while not started do rex.sleep(0.01) end
  local x = 0 for i = 1, 3e6 do x = x + i end
  worked = true
end }`)
	type result struct {
		res json.RawMessage
		err error
	}
	done := make(chan result)
	go func() {
		res, _, err := c.Lua.Act(gocontext.Background(), time.Minute, "sleeper", nil, Scope{}, "test", benchHost{})
		done <- result{res, err}
	}()

	// when
	// ... the other action works while the first sleeps
	if _, _, err := c.Lua.Act(gocontext.Background(), time.Minute, "busy", nil, Scope{}, "test", benchHost{}); err != nil {
		t.Fatal(err)
	}

	// then
	// ... the samples are those of its line, and hardly one of the sleeps
	r := <-done
	var got struct{ Line, Rest int }
	if r.err != nil || json.Unmarshal(r.res, &got) != nil || got.Line != 12 || got.Rest > 10 {
		t.Errorf("got %s, %v; want line 12, and 10 other samples at most", r.res, r.err)
	}
}

// TestProfileFromATimerInAScriptWithHandlers profiles what a script's
// handler runs, stopping the profile from a timer, as Rex's docs show.
func TestProfileFromATimerInAScriptWithHandlers(t *testing.T) {
	// given
	// ... a script that starts a profile, handles an event with work and
	// ... prints the profile from a timer, and an event for it
	src := `rex.profile.start()
rex.on("ping", function()
  local x = 0 for i = 1, 3e6 do x = x + i end
end)
rex.after(0.3, function()
  print(rex.profile.stop())
  rex.stop()
end)`
	var out bytes.Buffer
	s := NewScript(ScriptOptions{Source: []byte(src), Name: "t.lua", Host: benchHost{}, Err: io.Discard})
	defer s.Close()
	s.L.SetGlobal("print", s.L.NewFunction(func(L *lua.LState) int {
		out.WriteString(L.ToStringMeta(L.Get(1)).String())
		return 0
	}))
	if _, err := s.Run(); err != nil {
		t.Fatal(err)
	}
	s.Deliver(Event{Names: []string{"ping"}, Fields: json.RawMessage(`{}`)})

	// when
	// ... it serves the event, then the timer
	s.Serve(nil)

	// then
	// ... the profile has the handler's line first
	if !regexp.MustCompile(`^\d+ samples in \d+\.\d\d s, each for 1 ms\n *\d+\.\d% +\d+\.\d ms  t\.lua:3(\n|$)`).MatchString(out.String()) {
		t.Errorf("printed\n%s\nwant the totals, then t.lua:3", out.String())
	}
}

// TestProfileEndsWithItsConfiguration checks that a profile the file
// started is lost as the file reloads: stopping it then gives nil.
func TestProfileEndsWithItsConfiguration(t *testing.T) {
	// given
	// ... a file whose actions start and stop a profile, the first run
	path := filepath.Join(t.TempDir(), "init.lua")
	src := `rex.action{ name = "start", title = "Start", run = function() rex.profile.start() end }
rex.action{ name = "stop", title = "Stop", run = function() return tostring(rex.profile.stop()) end }`
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	c := LoadConfig(path, nil, nil)
	if _, _, err := c.Lua.Act(gocontext.Background(), time.Minute, "start", nil, Scope{}, "test", benchHost{}); err != nil {
		t.Fatal(err)
	}

	// when
	// ... the file reloads, and the second is stopped
	reloaded := LoadConfig(path, nil, nil)
	defer reloaded.Close()
	c.Close()
	res, _, err := reloaded.Lua.Act(gocontext.Background(), time.Minute, "stop", nil, Scope{}, "test", benchHost{})

	// then
	// ... there was none to stop
	if err != nil || string(res) != `"nil"` {
		t.Errorf("stop gave %s, %v; want \"nil\"", res, err)
	}
}

// TestProfileText checks the text of a profile against what Rex printed
// for one of 21 lines.
func TestProfileText(t *testing.T) {
	// given
	// ... the profile Rex printed, its samples taken back from the times
	p := &lua.Profile{Samples: 778, Duration: 0.08, Interval: 0.0001}
	for _, l := range [][2]int{{15, 107}, {4, 61}, {13, 46}, {5, 41}, {10, 40}, {11, 39}, {20, 39}, {3, 38}, {8, 35}, {17, 35},
		{7, 34}, {22, 33}, {6, 31}, {18, 31}, {16, 30}, {19, 29}, {2, 24}, {9, 24}, {12, 24}, {21, 21}, {14, 16}} {
		p.Lines = append(p.Lines, lua.ProfileLine{Source: "=t21", Line: l[0], Samples: int64(l[1])})
	}

	// when
	// ... it is shown
	got := profileText(p)

	// then
	// ... it is what Rex printed
	want := `778 samples in 0.08 s, each for 0.1 ms
 13.8%     10.7 ms  =t21:15
  7.8%      6.1 ms  =t21:4
  5.9%      4.6 ms  =t21:13
  5.3%      4.1 ms  =t21:5
  5.1%      4.0 ms  =t21:10
  5.0%      3.9 ms  =t21:11
  5.0%      3.9 ms  =t21:20
  4.9%      3.8 ms  =t21:3
  4.5%      3.5 ms  =t21:8
  4.5%      3.5 ms  =t21:17
  4.4%      3.4 ms  =t21:7
  4.2%      3.3 ms  =t21:22
  4.0%      3.1 ms  =t21:6
  4.0%      3.1 ms  =t21:18
  3.9%      3.0 ms  =t21:16
  3.7%      2.9 ms  =t21:19
  3.1%      2.4 ms  =t21:2
  3.1%      2.4 ms  =t21:9
  3.1%      2.4 ms  =t21:12
  2.7%      2.1 ms  =t21:21
and 1 more lines`
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}
