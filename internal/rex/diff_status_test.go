//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"slices"
)

// report is a step that makes an OSC 7501 report with body.
func report(body string) []string { return []string{"print", "\x1b]7501;" + body + "\x1b\\"} }

// mark sets the title to name, after and before a pause past the
// title's throttle, for a step to wait for.
func mark(name string) []string { return []string{"sleep", "0.2", "print", "\x1b]2;" + name + "\a", "sleep", "0.2"} }

// statusEvents names the events the program status scenarios compare.
const statusEvents = `{"names":["program_status_changed","program_status_removed","title_changed","child_exited"]}`

// bashBlock is a layout of one interactive bash, with no startup files.
var bashBlock = `{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["` + bash + `","--norc","--noprofile","-i"],"cwd":"/tmp","size":{"columns":80,"rows":10}}}}`

// typed is a terminal.write step that types text into block#1.
func typed(text string) call {
	return call{actor, tm("write"), `{"session_id":"session#1","block_id":"block#1","args":{"data":` + jsonString(text) + `}}`}
}

// statusList is a program_status step on block#1.
var statusList = call{actor, tm("program_status"), `{"session_id":"session#1","block_id":"block#1"}`}

// manyReports reports n working records, n1 to nn, at once.
func manyReports(n int) []string {
	var steps []string
	for i := 1; i <= n; i++ {
		steps = append(steps, report(fmt.Sprintf("state=working:id=n%d", i))...)
	}
	return steps
}

// statusScenarios are the differential test's scenarios of OSC 7501:
// what a report makes of its record, and when records go.
var statusScenarios = []scenario{
	// Reports that libghostty takes, those it drops whole, and pairs it
	// skips; app inherited from a parent; a clear of a record and those
	// beneath it.
	{"program status reports", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", slices.Concat(
			report(`state=working:app=brew:msg=SW5zdGFsbGluZw==:progress=40`),
				report(`state=blocked:kind=auth:app=brew:msg=UGFzc3dvcmQ/`),
				report(`state=working:id=us-east:title=VVMgRWFzdA:progress=40`),
				report(`state=done:id=us-east/x:msg=SGVhbHRoeQ==:progress=50:kind=auth`),
				report(`state=bogus`), report(`app=nostate`), report(`state=working:id=bad id`), report(`state=working:id=a//b`),
				report(`state=working:id=bad:msg=YmFkCmxpbmU=`), report(`state=working:id=bad:msg=!!!`),
				report(`state=blocked:id=p:progress=101:kind=bogus:app=bad*app:zz=1:nokey: state = blocked :app=a:app=b`),
				report(`state=blocked:id=q:progress=007:kind=question:title=w6kgw7xuw68=:msg=IHNwYWNlZCA=`),
				report(`state=idle:id=r:progress=5`), mark("MARK1"),
				report(`state=clear:id=us-east`), mark("MARK2"), []string{"sleep", "600"})...) + `}`},
		{observer, "events.block until MARK1", statusEvents},
		statusList,
		{observer, "events.block until MARK2", statusEvents},
		statusList,
	}},
	// working and blocked records go at a primary prompt, every record at
	// a full reset or a clear without an id, working and blocked ones as
	// the program exits; the list sorts by id. A program exits when a line
	// is typed, once each server has read its last reports, not after a
	// while: a busy server that read them after it exited would find no
	// owner for them.
	{"program status lifetimes", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`,"exit":{"on_completion":false}`, slices.Concat(
			report(`state=working`), report(`state=done:id=d`), report(`state=error:id=e`), report(`state=idle:id=i`), report(`state=blocked:id=b`),
				[]string{"print", "\x1b]133;A;k=s\a"}, mark("MARK0"), []string{"print", "\x1b]133;A\a"}, mark("MARK1"),
				report(`state=working`), []string{"print", "\x1bc"}, mark("MARK2"),
				report(`state=clear`), report(`state=clear:id=zz`),
				report(`state=working:id=a`), report(`state=working:id=a-b`), report(`state=working:id=a/b`), report(`state=working:id=A`), mark("MARK3"),
				report(`state=clear`), report(`state=working:id=x`), report(`state=done:id=y`), report(`state=idle:id=z`), mark("MARK4"), []string{"readline", "exit", "0"})...) + `}`},
		{observer, "events.block until MARK0", statusEvents},
		statusList,
		{observer, "events.block until MARK3", statusEvents},
		statusList,
		{observer, "events.block until MARK4", statusEvents},
		typed("\n"),
		{observer, "events.block until exit_code", statusEvents},
		statusList,
	}},
	// A terminal keeps 64 records, the one updated longest ago going for
	// a new one.
	{"program status eviction", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", slices.Concat(manyReports(66), mark("MARK"), []string{"sleep", "600"})...) + `}`},
		{observer, "events.block until MARK", `{"names":["program_status_removed","title_changed"]}`},
		statusList,
	}},
	// working and blocked records go once the process that reported them
	// is neither the foreground nor one of its parents: after Ctrl+C, and
	// as a command ends, but not while its parent waits in the foreground
	// or for the shell's own. Each step waits for the removal it expects,
	// and a program ends when a line is typed, not after a while: each
	// server sees the foreground as it polls, later under load, and takes
	// a report's owner to be the foreground as it reads the report, so a
	// program that ended before a busy server read its report would leave
	// it to the next one.
	{"program status leaves the foreground", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + bashBlock + `}`},
		typed(`printf '\033]7501;state=working:id=sh\007'` + "\n"),
		{observer, "events.block until id:sh", statusEvents},
		typed(`sh -c "printf '\033]7501;state=working\007'; printf '\033]7501;state=done:id=d\007'; printf '\033]7501;state=blocked:id=b\007'; sleep 600"` + "\n"),
		{observer, "events.block until blocked", statusEvents},
		typed("\x03"),
		{observer, "events.block until foreground", statusEvents},
		typed(`sh -c 'sh -c "printf \"\\033]7501;state=working:id=w\\007\""; read -t 1 x; printf "\033]2;MARK\007"; read -t 30 x'` + "\n"),
		{observer, "events.block until MARK", statusEvents},
		statusList,
		typed("\n"),
		{observer, "events.block until ids:[w]", statusEvents},
		typed(`sh -c "printf '\033]7501;state=working:id=w2\007'; read x"; sleep 600` + "\n"),
		{observer, "events.block until id:w2", statusEvents},
		typed("\n"),
		{observer, "events.block until ids:[w2]", statusEvents},
		statusList,
	}},
	// The server answers the query, whether or not a client shows the
	// terminal.
	{"program status query", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram(
			`stty raw -echo min 0 time 10; printf '\033]7501;?\033\\'; x=$(dd bs=1000 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n'); stty sane; printf "\033]2;REPLY:%s\007" "$x"; sleep 600`, "") + `}`},
		{observer, "events.block until REPLY", statusEvents},
	}},
}
