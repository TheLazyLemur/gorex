package rex

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// logRecords is what a server logs, as it logs it, in place of slog's
// default handler for the test's length. It takes what is logged at info
// and above, as a server does by default.
type logRecords struct {
	mu   sync.Mutex
	list []string
}

func (h *logRecords) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelInfo }
func (h *logRecords) WithAttrs([]slog.Attr) slog.Handler           { return h }
func (h *logRecords) WithGroup(string) slog.Handler                { return h }

// Handle keeps a configuration file's log as "LEVEL source message", the
// source empty when it has none.
func (h *logRecords) Handle(_ context.Context, r slog.Record) error {
	var component, source string
	r.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "component":
			component = a.Value.String()
		case "source":
			source = a.Value.String()
		}
		return true
	})
	if component == "config" {
		h.mu.Lock()
		h.list = append(h.list, fmt.Sprintf("%s %s %s", r.Level, source, r.Message))
		h.mu.Unlock()
	}
	return nil
}

// lines are the records once one has waitFor in it, or the wait ends.
func (h *logRecords) lines(waitFor string) []string {
	var got []string
	for i := 0; i < 250; i++ {
		h.mu.Lock()
		got = append([]string(nil), h.list...)
		h.mu.Unlock()
		if strings.Contains(strings.Join(got, "\n"), waitFor) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return got
}

// captureLog makes a server in this process log into the records.
func captureLog(t *testing.T) *logRecords {
	t.Helper()
	h := &logRecords{}
	was := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(was) })
	return h
}

// rexLogLine is a line of Rex's server log from the configuration file:
// its level, message and, when it has one, the file and line of the call.
var rexLogLine = regexp.MustCompile(`^\S+ \S+ (INFO|WARN|ERROR|DEBUG)\s+(.*?) command="rex server run" component=config(?: source=(\S+))?$`)

// rexConfigLog is Rex's log in dir as "LEVEL source message", once it has
// the line that says lines were dropped or the wait ends.
func rexConfigLog(dir string) []string {
	var out []string
	for i := 0; i < 250; i++ {
		b, _ := os.ReadFile(filepath.Join(dir, "rex.log"))
		out = out[:0]
		for _, l := range strings.Split(string(b), "\n") {
			if m := rexLogLine.FindStringSubmatch(l); m != nil {
				out = append(out, fmt.Sprintf("%s %s %s", m[1], m[3], m[2]))
			}
		}
		if strings.Contains(strings.Join(out, "\n"), "dropped") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return out
}

// asAny is lines as differences takes them. Rex draws a tab as four
// spaces, where GoRex's message keeps the tab.
func asAny(lines []string) []any {
	out := make([]any, len(lines))
	for i, l := range lines {
		out[i] = strings.ReplaceAll(l, "\t", "    ")
	}
	return out
}

// TestLuaLogDifferential checks that rex.log in the configuration file
// writes to the server's log as Rex's does: each level, the source line of
// the call, the arguments joined, a long line cut, and the burst of lines
// the server takes, with the rest dropped and counted once.
func TestLuaLogDifferential(t *testing.T) {
	// given
	// ... a configuration file with a call of each kind and a loop of 300
	// calls to pass the burst, loaded by a throwaway Rex and by GoRex
	testHome(t)
	path := filepath.Join(testDir(t), "init.lua")
	writeFile(t, path, `rex.log("hello from init")
rex.log("warn", "careful")
rex.log("error", "bad")
rex.log("debug", "hidden")
rex.log("deploy", 42)
rex.log("bogus", nil)
rex.log("info", "x", "y")
rex.log("`+strings.Repeat("é", 3000)+`")
rex.log(string.rep("x", 4096))
rex.log(string.rep("x", 4097))
for i = 1, 300 do rex.log("loop " .. i) end
`)
	rexDir := startRex(t, "--config", path)
	got := captureLog(t)
	o := DefaultOptions(testDir(t))
	o.Config = path
	ours, _ := serveWith(t, o)
	defer ours.Shutdown()

	// when
	// ... each has logged the file
	theirs, logged := rexConfigLog(rexDir), got.lines("dropped")

	// then
	// ... GoRex logged what Rex did: 200 lines and one for those dropped
	if len(theirs) != 201 {
		t.Fatalf("Rex logged %d lines, not 200 and the dropped, the last %q", len(theirs), theirs[len(theirs)-1])
	}
	if d := differences("", asAny(theirs), asAny(logged)); len(d) > 0 {
		t.Errorf("Rex %q\nGoRex %q\n%s", theirs, logged, strings.Join(d, "\n"))
	}
}

// TestLuaLogLines checks what Rex 1.1.0-preview.3 logs and GoRex follows: a
// message with several lines is several log lines of one source, and
// what would spoil a line is written out.
func TestLuaLogLines(t *testing.T) {
	// given
	// ... a configuration file whose calls hold newlines, a carriage
	// return and control characters
	path := filepath.Join(testDir(t), "init.lua")
	writeFile(t, path, `rex.log("one\ntwo\nthree")
rex.log("warn", "l1\nl2")
rex.log("a\n\nb")
rex.log("tail\n")
rex.log("\nlead")
rex.log("cr\r\nlf")
rex.log("m\rx")
rex.log("c\1d")
rex.log(string.rep("\1", 3000))
`)
	got := captureLog(t)
	o := DefaultOptions(testDir(t))
	o.Config = path

	// when
	// ... a server loads it
	ours, _ := serveWith(t, o)
	defer ours.Shutdown()

	// then
	// ... each line of a message is a log line, and the long one is cut
	// where its written-out form passes 4 KiB
	want := []string{
		"INFO init.lua:1 one", "INFO init.lua:1 two", "INFO init.lua:1 three",
		"WARN init.lua:2 l1", "WARN init.lua:2 l2",
		"INFO init.lua:3 a", "INFO init.lua:3 ", "INFO init.lua:3 b",
		"INFO init.lua:4 tail",
		"INFO init.lua:5 ", "INFO init.lua:5 lead",
		"INFO init.lua:6 cr", "INFO init.lua:6 lf",
		`INFO init.lua:7 m\rx`,
		`INFO init.lua:8 c\x01d`,
		"INFO init.lua:9 " + strings.Repeat(`\x01`, 1018) + "… (1982 more bytes)",
	}
	if d := differences("", asAny(want), asAny(got.lines("more bytes"))); len(d) > 0 {
		t.Errorf("%s", strings.Join(d, "\n"))
	}
}
