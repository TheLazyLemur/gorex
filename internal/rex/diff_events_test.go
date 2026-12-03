//go:build darwin || linux

package rex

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
	{"a program exits", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`sleep 0.5; exit 3`, "") + `}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`sleep 1; kill -TERM $$`, "") + `}`},
		{actor, "session.view until revision:4", `{"session_id":"session#1"}`},
		{observer, "events.block until signal", `{}`},
	}},
	{"a process starts", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["/bin/sh"],"cwd":"/tmp","size":{"columns":40,"rows":10}}}}}`},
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
