//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"slices"
	"strings"
)

// apart are steps that print each of texts, sleep seconds after each.
func apart(seconds string, texts ...string) []string {
	var steps []string
	for _, t := range texts {
		steps = append(steps, "print", t, "sleep", seconds)
	}
	return steps
}

// termEventSteps set a title and a directory, ring the bell, ask for
// notifications, report progress, copy to the clipboard, report
// directories the two other ways and set the title again, a quarter of
// a second apart, past Rex's throttle of each; then they wait.
var termEventSteps = slices.Concat(apart("0.25", "\x1b]2;first title\a", "\x1b]7;file://localhost/tmp\a", "\a", "\x1b]9;a body\a",
	"\x1b]777;notify;A title;A body\a", "\x1b]9;4;1;42\a", "\x1b]52;c;aGVsbG8gY2xpcA==\a\x1b]52;c;\a", "\x1b]1;an icon\a",
	"\x1b]9;9;/var\a", "\x1b]1337;CurrentDir=/usr\a", "\x1b]9;4;3\a", "\x1b]0;last title\a"), []string{"sleep", "600"})

// burstSteps set titles, directories and progress, copy and ring the
// bell three times each, at once, then wait.
var burstSteps = slices.Concat(apart("0.3", "\x1b]2;A\a\x1b]2;B\a\x1b]2;C\a", "\x1b]7;file:///a\a\x1b]7;file:///b\a\x1b]7;file:///c\a",
	"\x1b]9;4;1;1\a\x1b]9;4;1;2\a\x1b]9;4;1;3\a", "\x1b]52;c;YQ==\a\x1b]52;c;Yg==\a\x1b]52;c;Yw==\a", "\a\a\a"),
	[]string{"print", "\x1b]2;END\a", "sleep", "600"})

// notifySteps ask for notifications every way a program may, a quarter
// of a second apart: OSC 9 bare, empty, with semicolons, with ConEmu's
// numbered forms and ended by ST; OSC 777 with a title alone, a body
// alone, semicolons in the body, an action other than notify; OSC 99;
// then a burst of three, and of three bells; then they wait.
var notifySteps = slices.Concat(apart("0.25", "\x1b]9;\a", "\x1b]9;a;b;c\a", "\x1b]9;1;100\a", "\x1b]9;2;boxed\a", "\x1b]9;3;tab\a", "\x1b]9;12\a",
	"\x1b]9;st body\x1b\\", "\x1b]9;héllo ✓\a", "\x1b]777;notify;Title only\a", "\x1b]777;notify;;Body only\a", "\x1b]777;notify;T;B;c;d\a",
	"\x1b]777;other;x;y\a", "\x1b]777;notify\a", "\x1b]99;;kitty body\x1b\\", "\x1b]99;i=1:d=0;K title\x1b\\", "\x1b]99;i=1:p=body;K body\x1b\\",
	"\x1b]9;one\a\x1b]9;two\a\x1b]777;notify;3;three\a", "\a\a\a"), []string{"print", "\x1b]2;END\a", "sleep", "600"})

// portsChangeScript listens on 47821, stops, listens on 47822 and exits
// listening, two seconds apart, past the servers' scans of once a second
// while the program is new.
const portsChangeScript = `import socket, time
def listen(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind(("127.0.0.1", port)); s.listen(); return s
a = listen(47821); time.sleep(2); a.close(); time.sleep(2); b = listen(47822); time.sleep(2)`

// eventScenarios are the differential test's scenarios of events: a
// terminal's, which events.block compares, and the server's.
var eventScenarios = []scenario{
	{"terminal events", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", termEventSteps...) + `}`},
		{observer, "events.block until last title", `{}`},
	}},
	{"terminal events in bursts", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", burstSteps...) + `}`},
		{observer, "events.block until END", `{}`},
	}},
	{"desktop notifications", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", notifySteps...) + `}`},
		{observer, "events.block until END", `{"names":["desktop_notification","bell","title_changed","progress_report","pwd_changed"]}`},
	}},
	// Each change of the ports goes, and one more as the program exits
	// with ports listed.
	{"ports change", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram("exec python3 -c '"+portsChangeScript+"'", `,"exit":{"on_completion":false}`) + `}`},
		{observer, "events.block until 47822", `{"names":["ports_changed"]}`},
		{observer, "events.block until status:unsupported", `{"names":["ports_changed","child_exited"]}`},
	}},
	{"a program exits", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", "sleep", "0.5", "exit", "3") + `}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", "sleep", "1", "term") + `}`},
		{actor, "session.view until revision:4", `{"session_id":"session#1"}`},
		{observer, "events.block until signal", `{}`},
	}},
	// Each block that stays open is waited for by its child_exited, each
	// that closes by the view's revision; the closing ones sleep, so that
	// they close during the step that waits for them.
	{"a program's exit keeps its block", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`,"exit":{"on_completion":false}`, "exit", "0") + `}`},
		{observer, "events.block until exit_code:0", `{"names":["child_exited"]}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", "print", "failed", "exit", "3") + `}`},
		{observer, "events.block until exit_code:3", `{"names":["child_exited"]}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`,"exit":{"quick_exit_threshold_ms":2000}`, "sleep", "0.5", "exit", "4") + `}`},
		{observer, "events.block until exit_code:4", `{"names":["child_exited"]}`},
		// On Windows, which has no signals, it exits with 1, a failure
		// whose window stays only while the exit is quick.
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`,"exit":{"quick_exit_threshold_ms":60000}`, "term") + `}`},
		{observer, "events.block until signal", `{"names":["child_exited"]}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`,"exit":{"quick_exit_threshold_ms":0}`, "sleep", "0.2", "exit", "5") + `}`},
		// Its window closes before the next is made, however slowly the
		// next request comes under load.
		{actor, "session.view until revision:6", `{"session_id":"session#1"}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", "sleep", "0.35", "exit", "0") + `}`},
		{actor, "session.view until revision:8", `{"session_id":"session#1"}`},
		// A quick failure stays open; a long threshold keeps its exit
		// quick however slowly the program starts under load.
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`,"exit":{"quick_exit_threshold_ms":60000}`, "exit", "7") + `}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", "sleep", "0.5", "exit", "9") + `}`},
		{actor, "session.view until revision:11", `{"session_id":"session#1"}`},
		{observer, "events.block", `{"names":["child_exited"]}`},
		{actor, "session.list_blocks", `{"session_id":"session#1"}`},
		{actor, tm("process"), `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, tm("process"), `{"session_id":"session#1","block_id":"block#4"}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "stream.open", `{"session_id":"session#1","block_id":"block#2","until":"child_exited"}`},
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#2","args":{"data":"x"}}`},
		{actor, tm("resize"), `{"session_id":"session#1","block_id":"block#2","args":{"columns":50,"rows":12}}`},
		{actor, "stream.read", `{"session_id":"session#1","block_id":"block#2","until":"resize"}`},
		{observer, "events.block until columns:50", `{"names":["size_changed"]}`},
		{actor, tm("size"), `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, tm("input_mode"), `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "block.close", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "session.list_blocks", `{"session_id":"session#1"}`},
	}},
	// bash itself, not /bin/sh, which execs it: a server under load can
	// see the /bin/sh first.
	{"a process starts", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["` + bash + `","--norc","--noprofile"],"cwd":"/tmp","size":{"columns":40,"rows":10}}}}}`},
		{observer, "events.block until generation:2", `{"names":["process_changed"]}`},
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#1","args":{"data":"sleep 1\n"}}`},
		{observer, "events.block until generation:4", `{"names":["process_changed"]}`},
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#1","args":{"data":"cd /usr\n"}}`},
		{observer, "events.block until generation:5", `{"names":["process_changed"]}`},
		{actor, "stream.open", `{"session_id":"session#1","block_id":"block#1","until":"resize"}`},
		{observer, "events.block until generation:6", `{"names":["process_changed"]}`},
	}},
	{"a terminal resizes", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, tm("resize"), `{"session_id":"session#1","block_id":"block#1","args":{"columns":50,"rows":12}}`},
		{actor, tm("resize"), `{"session_id":"session#1","block_id":"block#1","args":{"columns":50,"rows":12}}`},
		{actor, tm("resize"), `{"session_id":"session#1","block_id":"block#1","args":{"columns":50,"rows":12,"cell_width_px":9,"cell_height_px":18}}`},
		{observer, tm("resize"), `{"session_id":"session#1","block_id":"block#1","args":{"columns":33,"rows":11}}`},
		{observer, "session.own_block", `{"session_id":"session#1","block_ids":["block#1"],"mode":"take"}`},
		{observer, "events.block until columns:33", `{"names":["size_changed"]}`},
	}},
}

// linksSteps print three lines, a link in the second, then wait.
var linksSteps = []string{"print", "hello world https://example.com/x\n\x1b]8;;https://ex.org/l\x1b\\link\x1b]8;;\x1b\\ end two\nthird line here\n", "sleep", "600"}

// mouse is a block.event of the mouse at a cell of block#1.
func mouse(action, mods string, x, y int) call {
	return call{actor, "block.event", fmt.Sprintf(`{"session_id":"session#1","block_id":"block#1","event":{"type":"mouse","payload":{"action":%q,"button":"left","mods":%q,"x":%d,"y":%d}}}`, action, mods, x, y)}
}

// drag drags the mouse from one cell to another of block#1.
func drag(mods string, x0, y0, x1, y1 int) []call {
	return []call{mouse("press", mods, x0, y0), mouse("motion", mods, x1, y1), mouse("release", mods, x1, y1)}
}

// clicks clicks a cell of block#1 n times in a row.
func clicks(n, x, y int) []call {
	var out []call
	for range n {
		out = append(out, mouse("press", "", x, y), mouse("release", "", x, y))
	}
	return out
}

// largeSteps print 119 lines of 499 digits, then wait.
var largeSteps = func() []string {
	var b strings.Builder
	for i := range 119 {
		fmt.Fprintf(&b, "%0499d\n", i)
	}
	return []string{"print", b.String() + "END", "sleep", "600"}
}()

func init() {
	eventScenarios = append(eventScenarios,
		scenario{"selections and links", slices.Concat([]call{
			{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", linksSteps...) + `}`},
			{actor, tm("format") + " until here", `{"session_id":"session#1","block_id":"block#1"}`}},
			drag("", 0, 0, 4, 0), drag("", 4, 0, 0, 0), drag("", 6, 0, 3, 2), drag("alt", 0, 2, 4, 2),
			clicks(2, 13, 0), clicks(3, 2, 2), clicks(1, 20, 2), clicks(1, 1, 1),
			[]call{{observer, "events.block until ex.org", `{"names":["selection_copied","url_clicked"]}`}})},
		// A pointer that moved without a word, or back, and a wrapped line.
		scenario{"selections that end elsewhere", []call{
			{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", catV(strings.Repeat("0123456789", 20)+"\r\nab   \r\nhere")...) + `}`},
			{actor, tm("format") + " until here", `{"session_id":"session#1","block_id":"block#1"}`},
			mouse("press", "", 2, 1), mouse("release", "", 6, 2),
			mouse("press", "", 9, 2), mouse("release", "", 3, 0),
			mouse("press", "", 1, 0), mouse("motion", "", 6, 0), mouse("release", "", 3, 0),
			mouse("press", "", 1, 0), mouse("motion", "", 6, 0), mouse("release", "", 1, 0),
			mouse("press", "", 1, 0), mouse("release", "", 900, 900),
			{observer, "events.block until here", `{"names":["selection_copied"]}`}}},
		scenario{"selections where the program takes the mouse", slices.Concat([]call{
			{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", catV("hello world\r\n\x1b]8;;https://ex.org/l\x1b\\link\x1b]8;;\x1b\\ end\r\n\x1b[?1000h\x1b[?1006h")...) + `}`},
			{actor, tm("format") + " until READY", `{"session_id":"session#1","block_id":"block#1"}`}},
			drag("", 0, 0, 4, 0), drag("shift", 6, 0, 9, 0), clicks(1, 1, 1),
			[]call{{observer, "events.block until ex.org", `{"names":["selection_copied","url_clicked"]}`},
				{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"paste","payload":{"text":"\n"}}}`},
				{actor, tm("format") + " until ^M", `{"session_id":"session#1","block_id":"block#1"}`}})},
		scenario{"server events", []call{
			{observer, "session.attach_all", `{"event_scope":"all"}`},
			{actor, "session.attach_all", `{"event_scope":"session"}`},
			{actor, "session.create", `{"label":"second"}`},
			{actor, "session.create", `{"label":"third","initial_windows":[{"layout":` + sh + `}]}`},
			{actor, "session.move", `{"session_id":"session#3","before_session_id":"session#1"}`},
			{actor, "session.move", `{"session_id":"session#3"}`},
			{actor, "session.move", `{"session_id":"session#3"}`},
			{stranger, "client.set_label", `{"label":"studio"}`},
			{stranger, "client.set_label", `{"label":"studio"}`},
			{extra, "conn.open", `{}`},
			{extra, "conn.close", `{}`},
			{actor, "session.destroy", `{"session_id":"session#2"}`},
			{observer, "session.attach_all", `{"event_scope":"session"}`},
			{actor, "session.create", `{"label":"fourth"}`},
			{stranger, "client.set_label", `{"label":"other"}`},
			{extra, "conn.open", `{}`},
			{extra, "conn.close", `{}`},
		}},
		scenario{"a large selection", slices.Concat([]call{
			{actor, "session.new_window", `{"session_id":"session#1","layout":{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":` + standinJSON(largeSteps...) + `,"cwd":` + jsonString(testWork) + `,"size":{"columns":500,"rows":120}}}}}`},
			{actor, tm("format") + " until END", `{"session_id":"session#1","block_id":"block#1"}`}},
			drag("", 0, 0, 499, 119),
			[]call{{observer, "events.block until bytes", `{"names":["selection_copied"]}`},
				{actor, tm("blob_read"), `{"session_id":"session#1","block_id":"block#1","args":{"id":1,"offset":59000}}`}})},
	)
}
