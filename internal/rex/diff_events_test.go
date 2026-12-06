//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"slices"
)

// termEventsScript sets a title and a directory, rings the bell, asks
// for notifications, reports progress, copies to the clipboard, reports
// directories the two other ways and sets the title again, a quarter of
// a second apart, past Rex's throttle of each; then it waits.
const termEventsScript = `for s in '\033]2;first title\007' '\033]7;file://localhost/tmp\007' '\007' '\033]9;a body\007' \
'\033]777;notify;A title;A body\007' '\033]9;4;1;42\007' '\033]52;c;aGVsbG8gY2xpcA==\007\033]52;c;\007' '\033]1;an icon\007' \
'\033]9;9;/var\007' '\033]1337;CurrentDir=/usr\007' '\033]9;4;3\007' '\033]0;last title\007'; do printf "$s"; sleep 0.25; done; sleep 600`

// burstScript sets titles, directories and progress, copies and rings
// the bell three times each, at once, then waits.
const burstScript = `printf '\033]2;A\007\033]2;B\007\033]2;C\007'; sleep 0.3; printf '\033]7;file:///a\007\033]7;file:///b\007\033]7;file:///c\007'; sleep 0.3
printf '\033]9;4;1;1\007\033]9;4;1;2\007\033]9;4;1;3\007'; sleep 0.3; printf '\033]52;c;YQ==\007\033]52;c;Yg==\007\033]52;c;Yw==\007'; sleep 0.3
printf '\007\007\007'; sleep 0.3; printf '\033]2;END\007'; sleep 600`

// notifyScript asks for notifications every way a program may, a
// quarter of a second apart: OSC 9 bare, empty, with semicolons, with
// ConEmu's numbered forms and ended by ST; OSC 777 with a title alone, a
// body alone, semicolons in the body, an action other than notify;
// OSC 99; then a burst of three, and of three bells; then it waits.
const notifyScript = `for s in '\033]9;\007' '\033]9;a;b;c\007' '\033]9;1;100\007' '\033]9;2;boxed\007' '\033]9;3;tab\007' '\033]9;12\007' \
'\033]9;st body\033\\' '\033]9;héllo ✓\007' '\033]777;notify;Title only\007' '\033]777;notify;;Body only\007' '\033]777;notify;T;B;c;d\007' \
'\033]777;other;x;y\007' '\033]777;notify\007' '\033]99;;kitty body\033\\' '\033]99;i=1:d=0;K title\033\\' '\033]99;i=1:p=body;K body\033\\'; \
do printf "$s"; sleep 0.25; done; printf '\033]9;one\007\033]9;two\007\033]777;notify;3;three\007'; sleep 0.25; printf '\007\007\007'; sleep 0.25
printf '\033]2;END\007'; sleep 600`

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
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(termEventsScript, "") + `}`},
		{observer, "events.block until last title", `{}`},
	}},
	{"terminal events in bursts", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(burstScript, "") + `}`},
		{observer, "events.block until END", `{}`},
	}},
	{"desktop notifications", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(notifyScript, "") + `}`},
		{observer, "events.block until END", `{"names":["desktop_notification","bell","title_changed","progress_report","pwd_changed"]}`},
	}},
	// Each change of the ports goes, and one more as the program exits
	// with ports listed.
	{"ports change", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("exec python3 -c '"+portsChangeScript+"'", `,"exit":{"on_completion":false}`) + `}`},
		{observer, "events.block until 47822", `{"names":["ports_changed"]}`},
		{observer, "events.block until status:unsupported", `{"names":["ports_changed","child_exited"]}`},
	}},
	{"a program exits", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`sleep 0.5; exit 3`, "") + `}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`sleep 1; kill -TERM $$`, "") + `}`},
		{actor, "session.view until revision:4", `{"session_id":"session#1"}`},
		{observer, "events.block until signal", `{}`},
	}},
	// Each block that stays open is waited for by its child_exited, each
	// that closes by the view's revision; the closing ones sleep, so that
	// they close during the step that waits for them.
	{"a program's exit keeps its block", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`exit 0`, `,"exit":{"on_completion":false}`) + `}`},
		{observer, "events.block until exit_code:0", `{"names":["child_exited"]}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`printf failed; exit 3`, "") + `}`},
		{observer, "events.block until exit_code:3", `{"names":["child_exited"]}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`sleep 0.5; exit 4`, `,"exit":{"quick_exit_threshold_ms":2000}`) + `}`},
		{observer, "events.block until exit_code:4", `{"names":["child_exited"]}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`kill -TERM $$`, "") + `}`},
		{observer, "events.block until signal", `{"names":["child_exited"]}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`sleep 0.2; exit 5`, `,"exit":{"quick_exit_threshold_ms":0}`) + `}`},
		// Its window closes before the next is made, however slowly the
		// next request comes under load.
		{actor, "session.view until revision:6", `{"session_id":"session#1"}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`sleep 0.35; exit 0`, "") + `}`},
		{actor, "session.view until revision:8", `{"session_id":"session#1"}`},
		// A quick failure stays open; a long threshold keeps its exit
		// quick however slowly the program starts under load.
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`exit 7`, `,"exit":{"quick_exit_threshold_ms":60000}`) + `}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`sleep 0.5; exit 9`, "") + `}`},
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

// linksScript prints three lines, a link in the second, then waits.
const linksScript = `printf 'hello world https://example.com/x\n\033]8;;https://ex.org/l\033\\link\033]8;;\033\\ end two\nthird line here\n'; sleep 600`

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

func init() {
	eventScenarios = append(eventScenarios,
		scenario{"selections and links", slices.Concat([]call{
			{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(linksScript, "") + `}`},
			{actor, tm("format") + " until here", `{"session_id":"session#1","block_id":"block#1"}`}},
			drag("", 0, 0, 4, 0), drag("", 4, 0, 0, 0), drag("", 6, 0, 3, 2), drag("alt", 0, 2, 4, 2),
			clicks(2, 13, 0), clicks(3, 2, 2), clicks(1, 20, 2), clicks(1, 1, 1),
			[]call{{observer, "events.block until ex.org", `{"names":["selection_copied","url_clicked"]}`}})},
		scenario{"selections where the program takes the mouse", slices.Concat([]call{
			{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`stty raw -echo; printf 'hello world\r\n\033]8;;https://ex.org/l\033\\link\033]8;;\033\\ end\r\n\033[?1000h\033[?1006hREADY'; exec cat -v`, "") + `}`},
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
			{actor, "session.new_window", `{"session_id":"session#1","layout":{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["/bin/sh","-c","i=0; while [ $i -lt 119 ]; do printf '%0499d\\n' $i; i=$((i+1)); done; printf END; sleep 600"],"cwd":"/tmp","size":{"columns":500,"rows":120}}}}}`},
			{actor, tm("format") + " until END", `{"session_id":"session#1","block_id":"block#1"}`}},
			drag("", 0, 0, 499, 119),
			[]call{{observer, "events.block until bytes", `{"names":["selection_copied"]}`},
				{actor, tm("blob_read"), `{"session_id":"session#1","block_id":"block#1","args":{"id":1,"offset":59000}}`}})},
	)
}
