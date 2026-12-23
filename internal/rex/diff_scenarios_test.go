//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"net/url"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// stateBlock is a 40×10 block that prints, with its input unseen, a
// title, a directory, a copy to the clipboard, its environment, coloured
// lines, a line that wraps and modes, then waits. It starts its program
// as no login program: on macOS Rex starts a login program under login,
// which then owns the terminal's foreground, and GoRex does not.
var stateBlock = func() string {
	var lines strings.Builder
	for i := range 12 {
		fmt.Fprintf(&lines, "line %d \x1b[1;3%dmcolour\x1b[0m  \n", i, i%8)
	}
	lines.WriteString("a long line that wraps around the forty column edge of this block\n\x1b[?2004h\x1b[?1hEND")
	return program(`,"env":{"A":"x","B":3,"TMPDIR":null,"HOME":null}`, "noecho",
		"print", "\x1b]2;diff title\a\x1b]7;file://localhost/tmp\a\x1b]52;c;aGVsbG8gY2xpcA==\aenv ",
		"printenv", "A", "print", " ", "printenv", "B", "print", " ", "printenv", "TMPDIR", "print", " ", "printenv", "HOME",
		"print", "\n"+lines.String(), "sleep", "600")
}()

// catSteps print coloured lines, more than a 40×10 block shows, and a
// title, then echo what is typed, unseen, a line at a time. Scenarios
// end a typed line with \r, as Enter does: a Windows console ends a line
// at \r alone, and a Unix terminal reads \r as \n.
var catSteps = func() []string {
	var b strings.Builder
	b.WriteString("\x1b]2;cat\a\x1b[?2004h")
	for i := range 14 {
		fmt.Fprintf(&b, "line %d \x1b[1;3%dmcolour\x1b[0m\n", i, i%8)
	}
	return []string{"noecho", "print", b.String() + "END", "cat"}
}()

// altSteps draw on the alternate screen, then wait.
var altSteps = []string{"noecho", "print", "\x1b[?1049h\x1b[Hfull screen\x1b[5;3Hdrawn END", "sleep", "600"}

// catV shows what it reads, as cat -v does, after setting modes.
func catV(modes string) []string { return []string{"raw", "print", modes + "READY", "catv"} }

// program is a 40×10 block running standin with steps, as no login
// program.
func program(more string, steps ...string) string {
	return `{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":` + standinJSON(steps...) +
		`,"cwd":` + jsonString(testWork) + `,"size":{"columns":40,"rows":10}` + more + `}}}`
}

// shProgram is a 40×10 block running a script of /bin/sh, as no login
// program, for what only a Unix program does.
func shProgram(script string, more string) string {
	return `{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["/bin/sh","-c",` + jsonString(script) +
		`],"cwd":"/tmp","size":{"columns":40,"rows":10}` + more + `}}}`
}

// movedDirs are the directory movedBlock moves to and the one it reports.
var movedDirs = map[bool][2]string{false: {"/usr", "/sbin"}, true: {`C:\Windows`, `C:\Windows\System32`}}[runtime.GOOS == "windows"]

// movedBlock starts in testWork, moves to one directory and reports
// another, so that a block taking any of them shows which.
var movedBlock = program("", "cd", movedDirs[0], "print", "\x1b]7;"+(&url.URL{Scheme: "file", Host: "localhost", Path: filepath.ToSlash(movedDirs[1])}).String()+"\aREADY", "sleep", "600")

// noDir is a layout of one block given no directory, which sleeps.
var noDir = `{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":` + standinJSON("sleep", "600") + `}}}`

// portsScript listens on 127.0.0.1 and ::1, then forks a child that
// shares those sockets, one that leaves the terminal's session to listen
// on 47812, and one whose parent exits, for it to listen on 47813 on the
// terminal with no parent there; each ends with the program. Each socket
// shares its port, as the other server's program may not have ended yet.
const portsScript = `import os, socket, time
def listen(family, addr, port):
    s = socket.socket(family); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind((addr, port)); s.listen(); return s
a, b = listen(socket.AF_INET, "127.0.0.1", 47811), listen(socket.AF_INET6, "::1", 47811)
p = os.getpid()
for kind in ("share", "leave", "orphan"):
    if os.fork() == 0:
        if kind == "leave": os.setsid(); c = listen(socket.AF_INET, "127.0.0.1", 47812)
        if kind == "orphan" and os.fork() != 0: os._exit(0)
        if kind == "orphan": time.sleep(0.2); c = listen(socket.AF_INET, "127.0.0.1", 47813)
        try:
            while True: os.kill(p, 0); time.sleep(0.1)
        finally: os._exit(0)
time.sleep(0.5); print("READY", flush=True); time.sleep(600)`

// manyPortsScript listens on 600 ports of 127.0.0.1, more than a ports
// reply holds; it binds them all first, so that no scan sees some
// listening and not the rest, and waits past Rex's reuse of a recent
// scan.
const manyPortsScript = `import socket, time
ss = [socket.socket() for _ in range(600)]
for i, s in enumerate(ss): s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1); s.bind(("127.0.0.1", 47900 + i))
for s in ss: s.listen()
time.sleep(1.5); print("READY", flush=True); time.sleep(600)`

// listDirScript makes ~/list-dir afresh, with directories, files, links
// and a directory it may not read, and works in it.
const listDirScript = `d="$HOME/list-dir"; chmod -R u+rwx "$d" 2>/dev/null; rm -rf "$d"
mkdir -p "$d/sub1" "$d/Sub2" "$d/.hid" "$d/noperm" && cd "$d" && touch f1 .hf && chmod 000 noperm
ln -s sub1 lnd; ln -s f1 lnf; ln -s nowhere broken; printf READY; exec sleep 600`

// hsplit and vsplit are layouts of two side by side and one above the
// other, the first taking the ratio given.
func hsplit(ratio, before, after string) string { return split("horizontal", ratio, before, after) }
func vsplit(ratio, before, after string) string { return split("vertical", ratio, before, after) }

func split(direction, ratio, before, after string) string {
	return `{"split":{"direction":"` + direction + `","ratio":` + ratio + `,"before":` + before + `,"after":` + after + `}}`
}

// floatsWindow makes a window of one tiled block with a floating layer of
// each bounds on it, in front of the one before.
func floatsWindow(bounds ...string) []call {
	steps := []call{{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`}}
	for _, b := range bounds {
		steps = append(steps, call{actor, "session.new_layer", `{"session_id":"session#1","bounds":` + b + `,"layout":` + sh + `}`})
	}
	return steps
}

// focusFrom moves the focus from a block in a direction, and views the result.
func focusFrom(block int, dir string, wrap bool) []call {
	return []call{
		{actor, "session.focus_block", fmt.Sprintf(`{"session_id":"session#1","block_id":"block#%d"}`, block)},
		{actor, "session.focus_direction", fmt.Sprintf(`{"session_id":"session#1","direction":%q,"wrap":%t}`, dir, wrap)},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}
}

// tm is a terminal method's full name.
func tm(name string) string { return TerminalCreator + "." + name }

// scenarios are the differential test's: one for each behaviour Rex's
// guide leaves open, and one for each family of session methods. Each
// starts after the prologue, with session#1 made and both the actor and
// the observer attached to it.
var scenarios = []scenario{
	{"no session_id", noSessionSteps()},
	{"malformed IDs and unknown methods", malformedSteps()},
	{"null, unknown and other-client IDs", idErrorSteps()},
	{"wrong-typed and missing fields, and each method's checks", inputErrorSteps()},
	{"a zombie in the foreground", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + zombieLayout + `}`},
		{observer, "events.block until generation:2", `{"names":["process_changed"]}`},
		{actor, tm("process"), `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#1","args":{"data":"\n"}}`},
		{actor, tm("format") + " until READY", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, tm("process"), `{"session_id":"session#1","block_id":"block#1"}`},
		{observer, "events.block until generation:3", `{"names":["process_changed"]}`},
	}},
	{"a reaped process group in the foreground", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + reapedLayout + `}`},
		{observer, "events.block until generation:2", `{"names":["process_changed"]}`},
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#1","args":{"data":"\n"}}`},
		{actor, tm("format") + " until READY", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, tm("process"), `{"session_id":"session#1","block_id":"block#1"}`},
		{observer, "events.block until generation:3", `{"names":["process_changed"]}`},
	}},
	// The program's descendants and the processes of its terminal are
	// looked at, but a child holding its parent's sockets is not listed;
	// a program that has exited has no ports.
	{"ports", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram("exec python3 -c '"+portsScript+"'", "") + `}`},
		{actor, tm("format") + " until READY", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, tm("ports"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + program("", "exit", "3") + `}`},
		{actor, tm("process") + " until exit_code", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, tm("ports"), `{"session_id":"session#1","block_id":"block#2"}`},
	}},
	// A reply too large is cut to fit, with an id to read it whole by,
	// which a second call while nothing changes gives again.
	{"a truncated ports reply", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram("exec python3 -c '"+manyPortsScript+"'", "") + `}`},
		{actor, tm("format") + " until READY", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, tm("ports"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("ports"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("blob_read"), `{"session_id":"session#1","block_id":"block#1","args":{"id":1,"max_bytes":90}}`},
	}},
	// A relative path is from the program's working directory, or the
	// home directory once it has exited.
	{"list_dir", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram(listDirScript, "") + `}`},
		{actor, tm("format") + " until READY", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, tm("list_dir"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("list_dir"), `{"session_id":"session#1","block_id":"block#1","args":{"files":true}}`},
		{actor, tm("list_dir"), `{"session_id":"session#1","block_id":"block#1","args":{"path":"~/list-dir","files":true,"prefix":"S"}}`},
		{actor, tm("list_dir"), `{"session_id":"session#1","block_id":"block#1","args":{"files":true,"limit":2}}`},
		{actor, tm("list_dir"), `{"session_id":"session#1","block_id":"block#1","args":{"path":"sub1/../lnd"}}`},
		{actor, tm("list_dir"), `{"session_id":"session#1","block_id":"block#1","args":{"path":"nope"}}`},
		{actor, tm("list_dir"), `{"session_id":"session#1","block_id":"block#1","args":{"path":"f1/x"}}`},
		{actor, tm("list_dir"), `{"session_id":"session#1","block_id":"block#1","args":{"path":"noperm"}}`},
		{actor, tm("list_dir"), `{"session_id":"session#1","block_id":"block#1","args":{"path":"broken"}}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + program("", "exit", "3") + `}`},
		{actor, tm("process") + " until exit_code", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, tm("list_dir"), `{"session_id":"session#1","block_id":"block#2","args":{"path":"list-dir"}}`},
	}},
	{"destroy", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.destroy", `{"session_id":"session#1"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	// A window moves to session#2, which the observer hears too, the
	// actor attached to it or not.
	{"transfer a window", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", "sleep", "600") + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.new_window", `{"session_id":"session#1","window_label":"two","layout":` + sh + `}`},
		{actor, "session.create", `{"label":"to"}`},
		{observer, "session.attach", `{"session_id":"session#2"}`},
		{actor, "stream.open", `{"session_id":"session#1","block_id":"block#1","until":"resize"}`},
		{actor, "session.transfer_window", `{"session_id":"session#1","window_id":"window#1","to_session_id":"session#2"}`},
		{actor, "stream.read", `{"session_id":"session#1","block_id":"block#1","until":"never"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{observer, "session.view", `{"session_id":"session#2"}`},
		{actor, "session.attach", `{"session_id":"session#2"}`},
		{actor, "session.new_window", `{"session_id":"session#2","layout":` + sh + `}`},
		{actor, "session.transfer_window", `{"session_id":"session#1","window_id":"window#2","to_session_id":"session#2","before_window_id":"window#1"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.view", `{"session_id":"session#2"}`},
		{actor, "session.transfer_window", `{"session_id":"session#2","window_id":"window#1","to_session_id":"session#1","focus":true}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.transfer_window", `{"session_id":"session#2","window_id":"window#2","to_session_id":"session#1","focus":true,"before_window_id":"window#1"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.view", `{"session_id":"session#2"}`},
		{actor, "session.transfer_window", `{"session_id":"session#1","window_id":"window#1","to_session_id":"session#1"}`},
		{actor, "session.transfer_window", `{"session_id":"session#1","window_id":"window#3","to_session_id":"session#2"}`},
		{actor, "session.transfer_window", `{"session_id":"session#1","window_id":"window#1","to_session_id":"session#2","before_window_id":"window#2"}`},
		{actor, "session.transfer_window", `{"session_id":"session#1","window_id":"window#1","to_session_id":"session:01a23af2-0000-7000-8000-000000000000"}`},
		{stranger, "session.transfer_window", `{"session_id":"session#1","window_id":"window#1","to_session_id":"session#2"}`},
	}},
	{"swap in an inactive window", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.swap_blocks", `{"session_id":"session#1","block_id":"block#1","other_block_id":"block#2"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.swap_blocks", `{"session_id":"session#1","block_id":"block#3","other_block_id":"block#2"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	{"focus_direction ties", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#2","direction":"vertical","side":"after","layout":` + sh + `}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"right"}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#3"}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"right"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"up"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left","wrap":true}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"down","wrap":true}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	// Of the blocks that share an edge with the focused one, the one the
	// focus was on last is the next, or, when it was on none, the one whose
	// top-left corner is nearest the focused block's.
	{"focus_direction goes back to where the focus came from", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#1","direction":"vertical","side":"before","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#2","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"up"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"down"}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#3"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"down"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"up"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"down"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"up"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	{"focus_direction round trip in an uneven layout", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#1","direction":"horizontal","side":"before","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#2","direction":"vertical","side":"after","ratio":0.64,"layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#1","direction":"vertical","side":"before","ratio":0.3,"layout":` + sh + `}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"right"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"down"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"right"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"up"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left","wrap":true}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left","wrap":true}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	{"focus_direction with a corner that only meets", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#1","direction":"vertical","side":"before","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#2","direction":"horizontal","side":"before","ratio":0.3,"layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#1","direction":"horizontal","side":"before","ratio":0.7,"layout":` + sh + `}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"down"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"up"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"down"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"right"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"up"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"up"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	{"focus_direction picks the corner nearest the top-left", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#1","direction":"vertical","side":"before","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#1","direction":"horizontal","side":"before","ratio":0.6,"layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#2","direction":"horizontal","side":"after","ratio":0.8,"layout":` + sh + `}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"up"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	// A floating layer that shares an edge competes as any block does; one
	// that does not is taken only when no block shares an edge.
	{"focus_direction beside a floating layer", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.new_layer", `{"session_id":"session#1","bounds":[0.5,0.2,0.2,0.3],"layout":` + sh + `}`},
		{actor, "session.new_layer", `{"session_id":"session#1","bounds":[0.6,0.1,0.2,0.2],"layout":` + sh + `}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"right"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left"}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#4"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"right"}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#3"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"right"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	// A block that lies beside no part of the focused one, wholly on that
	// side, is taken when no block does: the one whose top-left corner is
	// nearest the focused block's, not the one whose centre is.
	// Blocks still tied, in one layer: the later in layout order.
	{"focus_direction between tied blocks of one layer", slices.Concat(
		[]call{{actor, "session.new_window", `{"session_id":"session#1","layout":` + vsplit("0.25", vsplit("0.5", sh, sh), sh) + `}`}},
		focusFrom(2, "left", true),
		[]call{{actor, "session.new_window", `{"session_id":"session#1","layout":` + hsplit("0.5", vsplit("0.25", sh, vsplit("0.6666666666666666", sh, sh)), vsplit("0.5", sh, sh)) + `}`}},
		focusFrom(5, "right", false))},
	{"focus_direction to a block beside no part of the focused one", slices.Concat(
		floatsWindow("[0.9375,0.0625,0.0625,0.25]", "[0.25,0.625,0.25,0.3125]", "[0.5625,0.875,0.1875,0.125]", "[0.0625,0.5,0.0625,0.125]"),
		focusFrom(2, "left", false), focusFrom(2, "down", false), focusFrom(2, "up", false), focusFrom(2, "right", false),
		focusFrom(5, "right", false), focusFrom(3, "up", false))},
	// A block that only meets the focused one at a corner is wholly on that
	// side; one that crosses its edge is not.
	{"focus_direction needs a block wholly on that side", slices.Concat(
		floatsWindow("[0.5,0.5,0.125,0.125]", "[0.375,0.25,0.25,0.125]", "[0.375,0,0.125,0.125]"),
		focusFrom(2, "left", false), focusFrom(2, "right", false), focusFrom(3, "down", false), focusFrom(4, "right", false))},
	// A block beside part of the focused one, however far, is taken before
	// one that is not, however near.
	{"focus_direction prefers a block beside the focused one", slices.Concat(
		floatsWindow("[0.75,0.5,0.125,0.125]", "[0,0.5,0.125,0.125]", "[0.5,0.125,0.125,0.125]"),
		focusFrom(2, "left", false), focusFrom(4, "left", false), focusFrom(4, "down", false), focusFrom(3, "down", false))},
	// Blocks as near tie: of those at the least gap, the one the focus was on
	// last wins, then the one whose top-left corner is nearest; of those
	// beside no part of the focused one, the one whose corner is nearest, then
	// the one in front.
	{"focus_direction ties beside no part of the focused one", slices.Concat(
		floatsWindow("[0.5,0.5,0.125,0.125]", "[0.125,0.125,0.125,0.125]", "[0.125,0.875,0.125,0.125]"),
		focusFrom(2, "left", false),
		floatsWindow("[0.125,0.875,0.125,0.125]", "[0.125,0.125,0.125,0.125]", "[0.5,0.5,0.125,0.125]"),
		focusFrom(8, "left", false),
		floatsWindow("[0.0625,0.5,0.1875,0.25]", "[0.125,0.25,0.125,0.25]", "[0.75,0.375,0.125,0.25]"),
		focusFrom(12, "left", false),
		[]call{{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#10"}`}},
		focusFrom(12, "left", false))},
	// With wrap, a search from beyond the other edge takes a block beside no
	// part of the focused one as well.
	{"focus_direction wraps to a block beside no part of the focused one", slices.Concat(
		[]call{
			{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
			{actor, "session.new_split", `{"session_id":"session#1","direction":"vertical","side":"after","layout":` + sh + `}`}},
		focusFrom(1, "left", true), focusFrom(2, "right", true), focusFrom(1, "left", false))},
	// A block given no directory starts in the home directory, whatever
	// directory the block it splits, or the focused one, started in, moved
	// to or reported.
	// A block's process is waited for until it is standin, not the
	// process that starts it.
	{"a block given no directory", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + movedBlock + `}`},
		{actor, tm("format") + " until READY", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + noDir + `}`},
		{actor, tm("process") + " until standin", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#1","direction":"vertical","side":"after","layout":` + noDir + `}`},
		{actor, tm("process") + " until standin", `{"session_id":"session#1","block_id":"block#3"}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + noDir + `}`},
		{actor, tm("process") + " until standin", `{"session_id":"session#1","block_id":"block#4"}`},
	}},
	{"windows and splits", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_window", `{"session_id":"session#1","window_label":"two","focus":false,"layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","window_id":"window#1","direction":"vertical","side":"before","ratio":0.3,"layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#3","direction":"horizontal","side":"after","focus":false,"layout":` + sh + `}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"split#1","direction":"horizontal","side":"before","layout":` + sh + `}`},
		{actor, "session.set_window_label", `{"session_id":"session#1","window_id":"window#2","label":"renamed"}`},
		{actor, "session.move_window", `{"session_id":"session#1","window_id":"window#2","before_window_id":"window#1"}`},
		{actor, "session.focus_window", `{"session_id":"session#1","window_id":"window#2"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.close_window", `{"session_id":"session#1","window_id":"window#2"}`},
		{actor, "session.close_window", `{"session_id":"session#1"}`},
		{actor, "session.close_window", `{"session_id":"session#1"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	{"focus by order and history", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.focus_next_pane", `{"session_id":"session#1"}`},
		{actor, "session.focus_previous_window", `{"session_id":"session#1"}`},
		{actor, "session.focus_next_pane", `{"session_id":"session#1"}`},
		{actor, "session.focus_next_pane", `{"session_id":"session#1","wrap":true}`},
		{actor, "session.focus_previous_pane", `{"session_id":"session#1"}`},
		{actor, "session.focus_previous_pane", `{"session_id":"session#1","wrap":true}`},
		{actor, "session.focus_next_window", `{"session_id":"session#1"}`},
		{actor, "session.focus_next_window", `{"session_id":"session#1"}`},
		{actor, "session.focus_next_window", `{"session_id":"session#1","wrap":true}`},
		{actor, "focus_history.reverse", `{"session_id":"session#1"}`},
		{actor, "focus_history.reverse", `{"session_id":"session#1","cursor":1}`},
		{actor, "focus_history.reverse", `{"session_id":"session#1","not_window_id":"window#1"}`},
		{actor, "focus_history.reverse", `{}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	{"detach, move and swap blocks", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.detach_block", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "session.list_blocks", `{"session_id":"session#1"}`},
		{actor, "session.describe_block", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "session.move_block", `{"session_id":"session#1","block_id":"block#2","anchor_block_id":"block#1","direction":"vertical","side":"before","ratio":0.25}`},
		{actor, "session.swap_blocks", `{"session_id":"session#1","block_id":"block#1","other_block_id":"block#2"}`},
		{actor, "session.new_block", `{"session_id":"session#1","flavor":"com.superlogical.terminal.shell","label":"loose","options":{"shell":"none","login":false,"command":["/bin/sh","-c","sleep 600"],"cwd":"/tmp"}}`},
		{actor, "session.swap_blocks", `{"session_id":"session#1","block_id":"block#3","other_block_id":"block#2"}`},
		{actor, "session.move_block", `{"session_id":"session#1","block_id":"block#1","anchor_block_id":"block#1"}`},
		{actor, "session.move_block", `{"session_id":"session#1","block_id":"block#3","anchor_block_id":"block#2"}`},
		{actor, "session.detach_block", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.detach_block", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "session.detach_block", `{"session_id":"session#1","block_id":"block#3"}`},
		{actor, "session.describe_block", `{"session_id":"session#1","block_id":"block#3"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.list_blocks", `{"session_id":"session#1"}`},
	}},
	{"attach rules", []call{
		{stranger, "session.view", `{"session_id":"session#1"}`},
		{stranger, "session.list", `{}`},
		{stranger, "session.attach", `{"session_id":"session:01a23af2-0000-7000-8000-000000000000"}`},
		{stranger, "session.detach", `{"session_id":"session#1"}`},
		{stranger, "session.attach_all", `{"event_scope":"everything"}`},
		{stranger, "session.attach_all", `{"event_scope":"session"}`},
		{stranger, "session.view", `{"session_id":"session#1"}`},
		{stranger, "session.own_block", `{"session_id":"session#1"}`},
		{stranger, "session.list_clients", `{"session_id":"session#1"}`},
		{stranger, "session.bootstrap", `{"event_scope":"session","preferred_session_id":"session#1"}`},
		{stranger, "session.list_clients", `{"session_id":"session#1"}`},
		{stranger, "session.bootstrap", `{"event_scope":"all","attach_session_ids":[]}`},
		{stranger, "session.detach", `{"session_id":"session#1"}`},
		{actor, "session.detach", `{"session_id":"session#1"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.list_clients", `{"session_id":"session#1"}`},
		{actor, "session.attach", `{"session_id":"session#1"}`},
		{observer, "session.detach", `{"session_id":"session#1"}`},
		{actor, "session.set_label", `{"session_id":"session#1","label":"unheard"}`},
	}},
	// A tunnel in a layout is placed as a terminal is, from its own
	// options.
	{"tunnel in a layout", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":{"split":{"direction":"horizontal","before":{"block":{"flavor":"com.superlogical.tunnel.dial","options":{"host":"localhost","port":1}}},"after":{"block":{"flavor":"com.superlogical.tunnel.dial","label":"web","options":{"path":"/tmp/nosuch.sock","client_address":"127.0.0.1:1"}}}}}}`},
		{actor, "block.method", `{"session_id":"session#1","block_id":"block#2","method":"info"}`},
		{actor, "session.list_blocks", `{"session_id":"session#1"}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"vertical","layout":{"block":{"flavor":"com.superlogical.tunnel.dial","options":{"port":1}}}}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":{"block":{"flavor":"com.superlogical.tunnel.listen","options":{"shell":"none"}}}}`},
		// A block that fails to start ends those the layout started before
		// it, made and closed.
		{actor, "session.new_window", `{"session_id":"session#1","layout":{"split":{"direction":"horizontal","before":{"block":{"flavor":"com.superlogical.tunnel.dial","options":{"host":"localhost","port":1}}},"after":{"block":{"flavor":"com.superlogical.tunnel.dial","options":{"path":"relative.sock"}}}}}}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"vertical","layout":{"split":{"direction":"horizontal","before":{"block":{"flavor":"com.superlogical.tunnel.dial","options":{"host":"localhost","port":1}}},"after":{"block":{"flavor":"com.superlogical.tunnel.dial","options":{"path":"relative.sock"}}}}}}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":{"split":{"direction":"horizontal","before":{"block":{"flavor":"com.superlogical.tunnel.dial","options":{"host":"localhost","port":1}}},"after":{"split":{"direction":"vertical","before":{"block":{"flavor":"com.superlogical.tunnel.dial","options":{"host":"localhost","port":2}}},"after":{"block":{"flavor":"com.superlogical.tunnel.dial","options":{"path":"relative.sock"}}}}}}}}`},
		{actor, "session.list_blocks", `{"session_id":"session#1"}`},
	}},
	// An fs block in a layout is placed as a tunnel is, from its own
	// options.
	{"fs in a layout", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":{"block":{"flavor":"com.superlogical.fs.fs"}}}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"vertical","side":"after","layout":{"block":{"flavor":"com.superlogical.fs.fs","label":"root","options":{"working_dir":"/"}}}}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"vertical","side":"after","layout":{"block":{"flavor":"com.superlogical.fs.fs","options":{"working_dir":"relative"}}}}`},
		{actor, "session.list_blocks", `{"session_id":"session#1"}`},
	}},
	{"own and disown", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{observer, "session.own_block", `{"session_id":"session#1","block_ids":["block#1"]}`},
		{actor, "session.own_block", `{"session_id":"session#1","block_ids":["block#1"],"mode":"request"}`},
		{observer, "session.disown_block", `{"session_id":"session#1","block_ids":["block#1"]}`},
		{observer, "session.own_block", `{"session_id":"session#1","mode":"request"}`},
		{observer, "session.own_block", `{"session_id":"session#1"}`},
		{actor, "session.list_blocks", `{"session_id":"session#1"}`},
		{observer, "session.disown_block", `{"session_id":"session#1"}`},
		{stranger, "session.own_block", `{"session_id":"session#1"}`},
		{observer, "session.own_block", `{"session_id":"session#1","mode":"grab"}`},
		{observer, "session.own_block", `{"session_id":"session#1","block_ids":["block#2"]}`},
		{actor, "session.detach", `{"session_id":"session#1"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	// Focus goes back to where it was when a pane or a window closes,
	// by its program's exit, session.close_window or block.close, not to
	// the pane or window beside it.
	{"focus after a program exits", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", "readline") + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + program("", "readline") + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + program("", "readline") + `}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#3"}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#2","args":{"data":"\r"}}`},
		{actor, "session.view until revision:7", `{"session_id":"session#1"}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", "readline") + `}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", "readline") + `}`},
		{actor, "session.focus_window", `{"session_id":"session#1","window_id":"window#3"}`},
		{actor, "session.focus_window", `{"session_id":"session#1","window_id":"window#1"}`},
		{actor, "session.focus_window", `{"session_id":"session#1","window_id":"window#2"}`},
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#4","args":{"data":"\r"}}`},
		{actor, "session.view until revision:12", `{"session_id":"session#1"}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.focus_window", `{"session_id":"session#1","window_id":"window#5"}`},
		{actor, "session.focus_window", `{"session_id":"session#1","window_id":"window#1"}`},
		{actor, "session.focus_window", `{"session_id":"session#1","window_id":"window#4"}`},
		{actor, "session.close_window", `{"session_id":"session#1","window_id":"window#4"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.focus_window", `{"session_id":"session#1","window_id":"window#5"}`},
		{actor, "session.focus_window", `{"session_id":"session#1","window_id":"window#1"}`},
		{actor, "session.focus_window", `{"session_id":"session#1","window_id":"window#3"}`},
		{actor, "block.close", `{"session_id":"session#1","block_id":"block#5"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	{"close and zoom", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.zoom_block", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"vertical","side":"after","layout":` + sh + `}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.zoom_block", `{"session_id":"session#1"}`},
		{actor, "session.zoom_block", `{"session_id":"session#1","window_id":"window#1","zoom":true}`},
		{actor, "session.zoom_block", `{"session_id":"session#1","zoom":false}`},
		{actor, "block.close", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "block.close", `{"session_id":"session#1","window_id":"window#1"}`},
		{actor, "block.close", `{"session_id":"session#1","block_id":"block#3","keep_last":true}`},
		{actor, "block.close", `{"session_id":"session#1","block_id":"block#2","window_id":"window#1"}`},
		{actor, "block.close", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "block.close", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	{"sessions and labels", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.set_label", `{"session_id":"session#1","label":"renamed"}`},
		{actor, "session.set_block_label", `{"session_id":"session#1","block_id":"block#1","label":"tests"}`},
		{actor, "session.set_block_label", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.list_blocks", `{"session_id":"session#1"}`},
		{actor, "session.set_window_label", `{"session_id":"session#1","window_id":"window#1","label":""}`},
		{actor, "session.create", `{"label":"second"}`},
		{actor, "session.create", `{"label":"second"}`},
		{actor, "session.move", `{"session_id":"session#2","before_session_id":"session#1"}`},
		{actor, "session.attach", `{"session_id":"session#2"}`},
		{actor, "session.move", `{"session_id":"session#2","before_session_id":"session#1"}`},
		{actor, "session.list", `{}`},
		{actor, "session.destroy", `{"session_id":"session#2"}`},
		{actor, "session.list", `{}`},
	}},
	{"shell options refused", []call{
		{actor, "session.new_block", `{"session_id":"session#1","flavor":"com.superlogical.terminal.shell","options":{"login":false,"command":["true"],"args":["x"]}}`},
		{actor, "session.new_block", `{"session_id":"session#1","flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["true"],"env":{"A":true}}}`},
		{actor, "session.new_block", `{"session_id":"session#1","flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["true"],"size":{"columns":0,"rows":5}}}`},
		{actor, "session.new_block", `{"session_id":"session#1","flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["true"],"size":{"columns":5}}}`},
		{actor, "session.list_blocks", `{"session_id":"session#1"}`},
	}},
	// An error in a session's initial windows is worded with the window's
	// place first, however deep in its layout the block is.
	{"initial windows refused", []call{
		{actor, "session.create message", `{"initial_windows":[{"layout":` + sh + `},{"layout":{"block":{"flavor":"com.example.nope.thing"}}}]}`},
		{actor, "session.create message", `{"initial_windows":[{"layout":` + sh + `},{"layout":{"block":{"flavor":"com.superlogical.terminal.nope"}}}]}`},
		{actor, "session.create message", `{"initial_windows":[{"layout":{"split":{"direction":"horizontal","before":` + sh + `,"after":{"split":{"direction":"vertical","before":` + sh + `,"after":{"block":{"flavor":"com.example.nope.thing"}}}}}}}]}`},
		{actor, "session.create message", `{"initial_windows":[{"layout":` + sh + `},{"layout":{"block":{"flavor":""}}}]}`},
		{actor, "session.create message", `{"initial_windows":[{"layout":` + sh + `},{"layout":{"block":{"flavor":"com.superlogical.fs.fs","options":{"working_dir":"relative"}}}}]}`},
		{actor, "session.list", `{}`},
	}},
	{"creators", []call{
		{actor, "session.new_block", `{"session_id":"session#1","flavor":"com.example.nope.thing"}`},
		{actor, "session.new_block", `{"session_id":"session#1","flavor":"com.superlogical.terminal.nope"}`},
		{actor, "session.new_block", `{"session_id":"session#1","flavor":""}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":{"block":{"flavor":"com.example.nope.thing"}}}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, tm("nope"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, "com.example.nope.write", `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, "block.method", `{"session_id":"session#1","block_id":"block#1","method":"nope"}`},
		{actor, "session.list_blocks", `{"session_id":"session#1"}`},
	}},
	{"terminal state", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + stateBlock + `}`},
		{actor, tm("format") + " until END", `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{"format":"html"}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{"format":"vt"}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{"format":"vt","extra_charsets":true,"extra_cursor":true,"extra_hyperlink":true,"extra_keyboard":true,"extra_kitty_keyboard":true,"extra_modes":true,"extra_palette":true,"extra_protection":true,"extra_pwd":true,"extra_scrolling_region":true,"extra_style":true,"extra_tabstops":true}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{"trim":true,"unwrap":true}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{"format":"html","trim":true,"extra_cursor":true}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{"max_bytes":30}}`},
		{actor, tm("blob_read"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("blob_read"), `{"session_id":"session#1","block_id":"block#1","args":{"offset":30,"max_bytes":50}}`},
		{actor, tm("blob_read"), `{"session_id":"session#1","block_id":"block#1","args":{"id":1,"offset":100000}}`},
		{actor, tm("blob_read"), `{"session_id":"session#1","block_id":"block#1","args":{"id":7}}`},
		{actor, tm("blob_read"), `{"session_id":"session#1","block_id":"block#1","args":{"offset":-1}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{"format":"bogus"}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{"max_bytes":-1}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{"max_bytes":100000}}`},
		{actor, tm("title"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("pwd"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("clipboard_read"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("clipboard_read"), `{"session_id":"session#1","block_id":"block#1","args":{"max_bytes":4}}`},
		{actor, tm("clipboard_read"), `{"session_id":"session#1","block_id":"block#1","args":{"id":9}}`},
		{actor, tm("size"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("modes"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("input_mode"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("resize"), `{"session_id":"session#1","block_id":"block#1","args":{"columns":50,"rows":12}}`},
		{actor, tm("size"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
	}},
	{"clear and reset", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", catSteps...) + `}`},
		{actor, tm("format") + " until END", `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, "stream.open", `{"session_id":"session#1","block_id":"block#1","until":"resize"}`},
		{actor, tm("clear"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#1","args":{"data":"MARK1\r"}}`},
		{actor, "stream.read", `{"session_id":"session#1","block_id":"block#1","until":"MARK1"}`},
		{actor, tm("format") + " until MARK1", `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("reset"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("title"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("modes"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#1","args":{"data":"MARK2\r"}}`},
		{actor, "stream.read", `{"session_id":"session#1","block_id":"block#1","until":"MARK2"}`},
		{actor, tm("format") + " until MARK2", `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", altSteps...) + `}`},
		{actor, tm("format") + " until END", `{"session_id":"session#1","block_id":"block#2","args":{}}`},
		{actor, tm("clear"), `{"session_id":"session#1","block_id":"block#2","args":{}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#2","args":{}}`},
	}},
	{"themes", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", catSteps...) + `}`},
		{actor, tm("format") + " until END", `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, "stream.open", `{"session_id":"session#1","block_id":"block#1","until":"resize"}`},
		{actor, tm("set_theme"), `{"session_id":"session#1","block_id":"block#1","args":{"foreground":"#d6deeb","background":"011627","cursor":"#80a4c2","palette":["1=#ef5350","255=ffffff"],"scheme":"dark"}}`},
		{actor, "stream.read", `{"session_id":"session#1","block_id":"block#1","until":"theme"}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{"format":"html"}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{"format":"vt","extra_palette":true}}`},
		{observer, "stream.open", `{"session_id":"session#1","block_id":"block#1","until":"theme"}`},
		{actor, tm("set_theme"), `{"session_id":"session#1","block_id":"block#1","args":{"background":"#ffffff"}}`},
		{actor, "stream.read", `{"session_id":"session#1","block_id":"block#1","until":"theme"}`},
		{actor, tm("set_theme"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, "stream.read", `{"session_id":"session#1","block_id":"block#1","until":"theme"}`},
		{actor, tm("set_theme"), `{"session_id":"session#1","block_id":"block#1","args":{"foreground":"red"}}`},
		{actor, tm("set_theme"), `{"session_id":"session#1","block_id":"block#1","args":{"palette":["256=#000000"]}}`},
		{actor, tm("set_theme"), `{"session_id":"session#1","block_id":"block#1","args":{"scheme":"blue"}}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(`,"theme":{"background":"#102030"}`, catSteps...) + `}`},
		{actor, "stream.open", `{"session_id":"session#1","block_id":"block#2","until":"theme"}`},
		{actor, tm("format") + " until END", `{"session_id":"session#1","block_id":"block#2","args":{"format":"html"}}`},
	}},
	{"cell size", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", catSteps...) + `}`},
		{actor, tm("format") + " until END", `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, "stream.open", `{"session_id":"session#1","block_id":"block#1","until":"resize"}`},
		{actor, tm("resize"), `{"session_id":"session#1","block_id":"block#1","args":{"columns":40,"rows":10,"cell_width_px":10,"cell_height_px":20}}`},
		{actor, tm("size"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("resize"), `{"session_id":"session#1","block_id":"block#1","args":{"columns":41,"rows":10}}`},
		{actor, "stream.read", `{"session_id":"session#1","block_id":"block#1","until":"resize"}`},
		{actor, tm("size"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("resize"), `{"session_id":"session#1","block_id":"block#1","args":{"columns":41,"rows":10,"cell_width_px":10}}`},
	}},
	{"input events", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", catV("\x1b[?1h\x1b[?2004h\x1b[?1004h\x1b[?1002h\x1b[?1006h")...) + `}`},
		{actor, tm("format") + " until READY", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"key","payload":{"key":"arrow_up","mods":"","consumed_mods":"","text":"","unshifted_codepoint":0,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"paste","payload":{"text":"a\nb"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"focus","payload":{"action":"in"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"focus","payload":{"action":"out"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"focus","payload":{"action":"out"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"focus","payload":{}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"key","payload":{"key":"key_c","mods":"ctrl","consumed_mods":"","text":"","unshifted_codepoint":99,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"key","payload":{"key":"key_a","mods":"alt","consumed_mods":"","text":"","unshifted_codepoint":97,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"key","payload":{"key":"key_a","mods":"","consumed_mods":"","text":"a","unshifted_codepoint":97,"composing":false,"action":"release"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"key","payload":{"key":"key_a","mods":"","consumed_mods":"","text":"a","unshifted_codepoint":97,"composing":false,"action":"repeat"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"key","payload":{"key":"tab","mods":"shift","consumed_mods":"","text":"","unshifted_codepoint":9,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"key","payload":{"key":"f1","mods":"","consumed_mods":"","text":"","unshifted_codepoint":0,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"key","payload":{"key":"backspace","mods":"","consumed_mods":"","text":"","unshifted_codepoint":0,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"key","payload":{"key":"enter","mods":"","consumed_mods":"","text":"","unshifted_codepoint":13,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"key","payload":{"key":"key_a","mods":"shift","consumed_mods":"","text":"A","unshifted_codepoint":97,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"key","payload":{"text":"q"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"key","payload":{"key":"zzz","mods":"zzz","text":"w"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"key","payload":{"key":"digit_1","mods":"ctrl","consumed_mods":"","text":"","unshifted_codepoint":49,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"mouse","payload":{"action":"press","button":"left","x":3,"y":2}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"mouse","payload":{"action":"motion","x":4,"y":2}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"mouse","payload":{"action":"release","button":"left","x":4,"y":2}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"mouse","payload":{"action":"press","button":"right","x":50,"y":40,"mods":"shift+ctrl"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"mouse","payload":{"action":"release","button":"right","x":50,"y":40}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"mouse","payload":{"action":"motion","x":5,"y":5}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"wheel","payload":{"x":1,"y":1,"delta_y":5,"delta_mode":"line"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"wheel","payload":{"x":1,"y":1,"delta_y":-1,"delta_mode":"page"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{"type":"wheel","payload":{"x":2,"y":3,"delta_x":-2,"delta_y":20,"delta_mode":"pixel","mods":"alt"}}}`},
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#1","args":{"data":"END\n"}}`},
		{actor, tm("format") + " until END", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", catV("")...) + `}`},
		{actor, tm("format") + " until READY", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"key":"arrow_up","mods":"","consumed_mods":"","text":"","unshifted_codepoint":0,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"paste","payload":{"text":"a\nb"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"focus","payload":{"action":"in"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"focus","payload":{"action":"out"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"focus","payload":{"action":"out"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"focus","payload":{}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"key":"key_c","mods":"ctrl","consumed_mods":"","text":"","unshifted_codepoint":99,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"key":"key_a","mods":"alt","consumed_mods":"","text":"","unshifted_codepoint":97,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"key":"key_a","mods":"","consumed_mods":"","text":"a","unshifted_codepoint":97,"composing":false,"action":"release"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"key":"key_a","mods":"","consumed_mods":"","text":"a","unshifted_codepoint":97,"composing":false,"action":"repeat"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"key":"tab","mods":"shift","consumed_mods":"","text":"","unshifted_codepoint":9,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"key":"f1","mods":"","consumed_mods":"","text":"","unshifted_codepoint":0,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"key":"backspace","mods":"","consumed_mods":"","text":"","unshifted_codepoint":0,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"key":"enter","mods":"","consumed_mods":"","text":"","unshifted_codepoint":13,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"key":"key_a","mods":"shift","consumed_mods":"","text":"A","unshifted_codepoint":97,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"text":"q"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"key":"zzz","mods":"zzz","text":"w"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"key":"digit_1","mods":"ctrl","consumed_mods":"","text":"","unshifted_codepoint":49,"composing":false,"action":"press"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"mouse","payload":{"action":"press","button":"left","x":3,"y":2}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"mouse","payload":{"action":"motion","x":4,"y":2}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"mouse","payload":{"action":"release","button":"left","x":4,"y":2}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"mouse","payload":{"action":"press","button":"right","x":50,"y":40,"mods":"shift+ctrl"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"mouse","payload":{"action":"release","button":"right","x":50,"y":40}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"mouse","payload":{"action":"motion","x":5,"y":5}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"wheel","payload":{"x":1,"y":1,"delta_y":5,"delta_mode":"line"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"wheel","payload":{"x":1,"y":1,"delta_y":-1,"delta_mode":"page"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"wheel","payload":{"x":2,"y":3,"delta_x":-2,"delta_y":20,"delta_mode":"pixel","mods":"alt"}}}`},
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#2","args":{"data":"END\n"}}`},
		{actor, tm("format") + " until END", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":""}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"title_changed"}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"nope"}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"focus","payload":{"action":"sideways"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"action":"zzz"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"key","payload":{"mods":1}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"mouse","payload":{"action":"move"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"mouse","payload":{"x":"zzz"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"wheel","payload":{"delta_mode":"lines"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"wheel","payload":{"delta_y":"zzz"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"paste","payload":{"text":1}}}`},
		{actor, "block.event", `{"session_id":"session#1","event":{"type":"paste","payload":{"text":"x"}}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "block.event", `{"session_id":"session:01a23af2-0000-7000-8000-000000000000","block_id":"block#2","event":{"type":"paste"}}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block:01a23af2-0000-7000-8000-000000000000","event":{"type":"paste"}}`},
		{stranger, "block.event", `{"session_id":"session#1","block_id":"block#2","event":{"type":"paste"}}`},
	}},
	{"input method", inputMethodSteps()},
	{"format area", formatAreaSteps()},
	{"block lives and layers", blockLifeSteps()},
}

// blockLifeSteps are revision 36's: what block_created and block_closed
// say of a block, and why it closed, and the layer of each block in
// session.list_blocks, session.describe_block, target.resolve and
// target.complete. The actor's script labels another session, one the
// observer is not attached to, with each event a script hears, and an
// action of the configuration file reports the layers as Lua sees them.
func blockLifeSteps() []call {
	script := `local function tell(ctx, kind, ev)
  for _, s in ipairs(rex.call("session.list", {}).sessions) do
    if s.session_id ~= ctx.session_id then
      rex.call("session.set_label", {session_id = s.session_id, label = table.concat({kind, ev.creator_name or "-", ev.flavor or "-", ev.label or "-", ev.reason or "-"}, " ")})
    end
  end
end
rex.on("block_created", function(ctx, ev) tell(ctx, "created", ev) end)
rex.on("block_closed", function(ctx, ev) tell(ctx, "closed", ev) end)`
	in := func(more string) string { return `{"session_id":"session#1"` + more + `}` }
	layout := func(label, command string) string {
		return `{"block":{"flavor":"com.superlogical.terminal.shell","label":"` + label + `","options":{"shell":"none","login":false,"command":["/bin/sh","-c","` + command + `"],"cwd":"/tmp"}}}`
	}
	told := func(what string) call {
		return call{observer, "session.list until " + strings.Replace(what, " ", " com.superlogical.terminal com.superlogical.terminal.shell ", 1), `{}`}
	}
	return []call{
		{actor, "session.create", `{"label":"mailbox"}`},
		{actor, "session.attach", `{"session_id":"session#2"}`},
		{actor, "client.set_script", fmt.Sprintf(`{"scripts":[{"name":"lives.lua","source":%q}]}`, script)},
		{actor, "config.use", `{"init.lua":"lives.lua"}`},
		{actor, "server.config_reload words", `{}`},
		{actor, "session.new_window", in(`,"layout":` + layout("main", "sleep 600"))},
		told("created main -"),
		{actor, "session.new_split", in(`,"anchor_id":"block#1","direction":"horizontal","side":"after","layout":` + sh)},
		told("created shell -"),
		{actor, "session.new_layer", in(`,"bounds":[0.1,0.1,0.5,0.5],"layout":` + layout("pop", "sleep 600"))},
		told("created pop -"),
		{actor, "session.new_block", in(`,"flavor":"com.superlogical.terminal.shell","label":"bg","options":{"shell":"none","login":false,"command":["/bin/sh","-c","sleep 600"],"cwd":"/tmp"}`)},
		told("created bg -"),
		{actor, "client.action", `{"action":"blocks","args":{"s":"session#1","b":"block#3"}}`},
		{actor, "block.close", in(`,"block_id":"block#4"`)},
		told("closed bg request"),
		{actor, "block.close", in(`,"block_id":"block#2"`)},
		told("closed shell request"),
		{actor, "session.close_layer", in(`,"layer_id":"layer#1"`)},
		told("closed pop request"),
		{actor, "session.new_window", in(`,"layout":` + layout("brief", "sleep 1"))},
		told("closed brief exit"),
		{actor, "session.close_window", in(`,"window_id":"window#1"`)},
		told("closed main request"),
	}
}

// formatAreaSteps ask format for parts of a terminal with scrollback and
// of one on the alternate screen, through client.action, and for areas
// it refuses, and as a method.
// The observer waits for output, so that the actor's request ids, which
// ordered_after gives, are the same on each server.
func formatAreaSteps() []call {
	format := func(block int, args string) call {
		return call{actor, "client.action", fmt.Sprintf(`{"session_id":"session#1","block_id":"block#%d","action":%q,"args":%s}`, block, tm("format"), args)}
	}
	part := `{"area":{"from":{"tag":"active","x":0,"y":1},"to":{"tag":"active","x":3,"y":1}}}`
	steps := []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", catSteps...) + `}`},
		{observer, tm("format") + " until END", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":` + part + `}`},
		{actor, "block.method", `{"session_id":"session#1","block_id":"block#1","method":"format","args":` + part + `}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", altSteps...) + `}`},
		{observer, tm("format") + " until END", `{"session_id":"session#1","block_id":"block#2"}`},
	}
	for _, args := range []string{part,
		`{"area":{"from":{"tag":"active","x":0,"y":0}}}`, `{"area":{"to":"cursor"}}`, `{"area":{"from":"cursor"}}`,
		`{"area":{"from":{"tag":"active","x":2,"y":1},"to":{"tag":"active","x":9,"y":3},"rectangle":true}}`,
		`{"area":{"from":{"tag":"active","x":9,"y":1},"to":{"tag":"active","x":2,"y":3},"rectangle":true}}`,
		`{"area":{"from":{"tag":"active","x":9,"y":3},"to":{"tag":"active","x":2,"y":1}}}`,
		`{"area":{"from":{"tag":"history","x":0,"y":0},"to":{"tag":"history","x":39,"y":1}}}`,
		`{"area":{"from":{"tag":"screen","y":3},"to":{"tag":"screen","x":3,"y":6}}}`,
		`{"area":{"from":{"tag":"active"}},"format":"html"}`, `{"area":{"from":{"tag":"active"}},"format":"vt"}`,
		`{"area":{"to":"cursor"},"trim":true,"unwrap":true}`, `{"area":{"from":{"tag":"active"}},"max_bytes":20}`,
		`{"area":null}`, `{"area":{}}`, `{"area":{"from":null,"to":null,"rectangle":true}}`, `{"area":{"bogus":1}}`,
		`{"area":5}`, `{"area":{"from":5}}`, `{"area":{"from":"Cursor"}}`, `{"area":{"to":"foo"}}`, `{"area":{"rectangle":"yes"}}`,
		`{"area":{"from":{"tag":"viewport","x":0,"y":0}}}`, `{"area":{"from":{"x":0,"y":0}}}`, `{"area":{"from":{"tag":""}}}`,
		`{"area":{"from":{"tag":"active","x":-1}}}`, `{"area":{"from":{"tag":"active","x":1.5}}}`, `{"area":{"from":{"tag":"active","y":5000000000}}}`,
		`{"area":{"from":{"tag":"active","x":40}}}`, `{"area":{"to":{"tag":"active","y":10}}}`, `{"area":{"from":{"tag":"history","y":5}}}`,
		`{"area":{"from":{"tag":"screen","y":15}}}`, `{"area":{"from":{"tag":"active","x":40},"to":{"tag":"active","y":10}}}`} {
		steps = append(steps, format(1, args))
	}
	for _, args := range []string{`{"area":{"from":{"tag":"active","x":0,"y":0},"to":{"tag":"active","x":10,"y":0}}}`,
		`{"area":{"from":{"tag":"screen","x":2,"y":4}}}`, `{"area":{"to":"cursor"}}`, `{"area":{"from":{"tag":"history"}}}`} {
		steps = append(steps, format(2, args))
	}
	return steps
}

// inputMethodSteps send the terminal's input method every kind of part,
// through client.action, to a program with bracketed paste on and to one
// with it off, then parts it refuses, which send nothing: z would show,
// and as a method. The observer waits for output, so that the actor's
// request ids, which ordered_after gives, are the same on each server.
func inputMethodSteps() []call {
	parts := `{"parts":[{"text":"a\u001b[A"},{"paste":"x\u0003y\u001b\tz\nq\r"},{"paste":""},{"text":""},{"text":"b","paste":null},` +
		`{"key":"ctrl+c"},{"key":"enter"},{"key":"up"},{"key":"a"},{"key":"shift+a"},{"key":"alt+b"},{"key":"f5"},{"key":"ENTER"},{"key":"[KeyQ]"},{"key":"ctrl+shift+x"}]}`
	input := func(block int, args string) call {
		return call{actor, "client.action", fmt.Sprintf(`{"session_id":"session#1","block_id":"block#%d","action":%q,"args":%s}`, block, tm("input"), args)}
	}
	steps := []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", catV("\x1b[?2004h")...) + `}`},
		{observer, tm("format") + " until READY", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", catV("")...) + `}`},
		{observer, tm("format") + " until READY", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, tm("input"), `{"session_id":"session#1","block_id":"block#2","args":{"parts":[{"text":"z"}]}}`},
		{actor, "block.method", `{"session_id":"session#1","block_id":"block#2","method":"input","args":{}}`},
		input(1, parts),
		input(1, `{"parts":[{"paste":"echo hi"},{"key":"enter"}]}`),
		input(2, parts),
		input(2, `{"parts":[{"paste":"echo hi"},{"key":"enter"}]}`),
	}
	for _, args := range []string{`{"parts":[]}`, `{"parts":null}`, `{}`, `{"parts":"x"}`, `{"parts":[{}]}`, `{"parts":[{"text":null}]}`, `{"parts":[{"foo":"z"}]}`,
		`{"parts":[{"text":"z","key":"enter"}]}`, `{"parts":[{"key":"nope"}]}`, `{"parts":[{"key":""}]}`, `{"parts":[{"key":"é"}]}`, `{"parts":[{"text":"z"},{"key":"nope"}]}`} {
		steps = append(steps, input(2, args))
	}
	for _, b := range []string{"block#1", "block#2"} {
		steps = append(steps,
			call{actor, tm("write"), `{"session_id":"session#1","block_id":"` + b + `","args":{"data":"END\n"}}`},
			call{actor, tm("format") + " until END", `{"session_id":"session#1","block_id":"` + b + `"}`},
		)
	}
	return steps
}

// noSessionSteps call each method that acts on a session with none:
// most fail with bad_request, but those Rex looks for the session in
// first, which fail with session_not_found.
func noSessionSteps() []call {
	var steps []call
	for _, m := range strings.Fields(`session.view session.new_window session.new_split session.new_block session.close_window
		session.focus_block session.focus_direction session.focus_next_pane session.focus_window session.move_block
		session.move_window session.swap_blocks session.zoom_block session.resize_pane session.set_label
		session.set_window_label session.set_block_label session.detach_block session.list_blocks session.describe_block
		session.own_block session.disown_block block.close block.event block.method data.connect client.key client.action`) {
		steps = append(steps, call{actor, m, `{}`})
	}
	return append(steps, call{actor, tm("pwd"), `{}`})
}

// malformedSteps name IDs that are not of their kind, or whose UUID is
// malformed, which fail with bad_request before anything is looked up
// but after the caller's attachment is checked, the first in the order
// of their fields' names, a session method's session_id before the rest;
// and methods there are not.
func malformedSteps() []call {
	key := `{"key":"a","mods":"","utf8":"a","code":97,"action":"press"}`
	steps := []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.create", `{"label":"to"}`},
		{stranger, "session.transfer_window", `{"session_id":"session#1","window_id":"x","to_session_id":"session#2"}`},
		{actor, "session.view", `{"session_id":"session:01A23AF2-0000-7000-8000-00000000000A"}`},
		{actor, "session.view", `{"session_id":"session:01a23af200007000800000000000000a"}`},
		{actor, "session.view", `{"session_id":"session:{01a23af2-0000-7000-8000-00000000000a}"}`},
	}
	for _, s := range []call{
		{actor, "session.transfer_window", `{"session_id":"x","window_id":"window#1","to_session_id":"session#2"}`},
		{actor, "session.transfer_window", `{"session_id":"session#1","window_id":"window:zz","to_session_id":"session#2"}`},
		{actor, "session.transfer_window", `{"session_id":"session#1","window_id":"window#1","to_session_id":"session:01a23af2-0000-7000-8000-00000000000g"}`},
		{actor, "session.transfer_window", `{"session_id":"session#1","window_id":"y","to_session_id":"session#2","before_window_id":"w"}`},
		{actor, "session.focus_window", `{"session_id":"","window_id":"window#1"}`},
		{actor, "session.focus_window", `{"session_id":"session#1","window_id":"block#1"}`},
		{actor, "session.swap_blocks", `{"session_id":"session#1","other_block_id":"y","block_id":"z"}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"x","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"split:x","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.raise_layer", `{"session_id":"session#1","layer_id":"layer:01a23af2-0000-7000-8000-00000000000a","relative_layer_id":"layer:zz"}`},
		{actor, "session.own_block", `{"session_id":"session#1","block_ids":["block#1","x"]}`},
		{actor, "session.view", `{"session_id":"session:urn:uuix:01a23af2-0000-7000-8000-00000000000a"}`},
		{actor, "block.close", `{"session_id":"x","block_id":"y"}`},
		{actor, "client.action", `{"session_id":"x","action":"x"}`},
		{actor, "client.key", `{"session_id":"session#1","block_id":"y","key":` + key + `}`},
		{actor, tm("pwd"), `{"session_id":"session#1","block_id":"x"}`},
		{actor, "client.inspect", `{"client_id":"client:x"}`},
		{actor, "client.perform", `{"client_id":"client:01a23af2-0000-7000-8000-00000000000a","action":"x","block_id":""}`},
		{actor, "session.bootstrap", `{"event_scope":"session","attach_session_ids":[""]}`},
		{actor, "focus_history.reverse", `{"session_id":"session#1","not_window_id":"x"}`},
		{actor, "bogus", `{}`},
		{actor, "session.bogus", `{"session_id":"session#1"}`},
		{actor, tm("bogus"), `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "block.method", `{"session_id":"session#1","block_id":"block#1","method":"bogus","args":{}}`},
	} {
		s.method += " message"
		steps = append(steps, s)
	}
	return steps
}

// idErrorSteps name IDs that are null, which Rex decodes as left out,
// or the zero ID in a list; IDs that name nothing, which Rex quotes as
// it spells them, lower case and hyphenated; another client's ID where
// the caller's own is the only one accepted; and malformed IDs on the
// way to a block's stream and its events. Each compares its message.
func idErrorSteps() []call {
	key := `{"key":"a","mods":"","utf8":"a","code":97,"action":"press"}`
	const (
		upper   = "01A23AF2-0000-7000-8000-00000000000A"
		unknown = "01a23af2-0000-7000-8000-00000000000a"
	)
	steps := []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.create", `{"label":"to"}`},
	}
	for _, s := range []call{
		{actor, "session.view", `{"session_id":null}`},
		{actor, "session.new_window", `{}`},
		{actor, "session.list_clients", `{"session_id":null}`},
		{actor, "session.attach", `{"session_id":null}`},
		{actor, "session.destroy", `{}`},
		{actor, "session.transfer_window", `{"session_id":"session#1","window_id":"window#1","to_session_id":null}`},
		{actor, "session.own_block", `{"session_id":"session#1","block_ids":[null]}`},
		{actor, "block.close", `{"session_id":"session#1","block_id":null}`},
		{actor, "block.method", `{"session_id":"session#1","block_id":null,"method":"process","args":{}}`},
		{actor, "block.method", `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("pwd"), `{"session_id":"session#1","block_id":null}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":null,"event":{"type":"paste","payload":{"text":""}}}`},
		{actor, "data.connect", `{"session_id":"session#1","block_id":null,"data_ref_id":"terminal","subprotocol":"x"}`},
		{actor, "data.connect", `{"session_id":"session#1","data_ref_id":"terminal","subprotocol":"x"}`},
		{actor, "session.view", `{"session_id":"session:` + upper + `"}`},
		{actor, "session.view", `{"session_id":"session:{` + upper + `}"}`},
		{actor, "session.view", `{"session_id":"session:urn:uuid:` + upper + `"}`},
		{actor, "session.view", `{"session_id":"session:01a23af200007000800000000000000a"}`},
		{actor, "session.focus_window", `{"session_id":"session#1","window_id":"window:` + upper + `"}`},
		{actor, "session.close_window", `{"session_id":"session#1","window_id":"window:` + unknown + `"}`},
		{actor, "session.set_window_label", `{"session_id":"session#1","window_id":"window:` + unknown + `","label":"x"}`},
		{actor, "block.close", `{"session_id":"session#1","window_id":"window:` + unknown + `"}`},
		{actor, "block.close", `{"session_id":"session#1","block_id":"block:` + upper + `"}`},
		{actor, "block.close", `{"session_id":"session#1","block_id":"block#1","window_id":"window#1"}`},
		{actor, "session.zoom_block", `{"session_id":"session#1","block_id":"block#1","window_id":"window#1"}`},
		{actor, "block.method", `{"session_id":"session#1","block_id":"block:` + upper + `","method":"process","args":{}}`},
		{actor, "data.connect", `{"session_id":"session#1","block_id":"block:` + unknown + `","data_ref_id":"terminal","subprotocol":"x"}`},
		{actor, "session.describe_block", `{"session_id":"session#1","block_id":"block:` + unknown + `"}`},
		{actor, "session.detach_block", `{"session_id":"session#1","block_id":"block:` + unknown + `"}`},
		{actor, "session.set_block_label", `{"session_id":"session#1","block_id":"block:` + unknown + `","label":"x"}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block:` + unknown + `"}`},
		{actor, "session.swap_blocks", `{"session_id":"session#1","block_id":"block:` + unknown + `","other_block_id":"block#1"}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block:` + unknown + `","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","window_id":"window:` + unknown + `","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "client.inspect", `{"client_id":"client:` + upper + `"}`},
		{actor, "client.set_label", `{"client_id":"client#observer","label":"x"}`},
		{actor, "client.set_label", `{"client_id":"client:` + unknown + `","label":"x"}`},
		{actor, "client.set_label", `{"client_id":"client#actor"}`},
		{actor, "client.keymap", `{"client_id":"client#observer"}`},
		{actor, "client.set_script", `{"client_id":"client#observer","scripts":[]}`},
		{actor, "client.undo_close", `{"client_id":"client#observer"}`},
		{actor, "client.reply", `{"client_id":"client#observer","call_id":"x","result":null}`},
		{actor, "client.action", `{"client_id":"client#observer","session_id":"session#1","action":"x"}`},
		{actor, "client.key", `{"client_id":"client#observer","session_id":"session#1","key":` + key + `}`},
		{actor, "client.key", `{}`},
		{actor, "client.action", `{}`},
		{actor, "data.connect", `{"session_id":"x","block_id":"block#1","data_ref_id":"terminal","subprotocol":"x"}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"x","event":{"type":"paste","payload":{"text":""}}}`},
		{actor, "client.set_script", `{"scripts":[{"name":"a.lua","source":"pcall(rex.call, 'bogus', {}) rex.call('', {})"}]}`},
	} {
		s.method += " message"
		steps = append(steps, s)
	}
	return steps
}

// inputErrorSteps give fields of the wrong type, fields missing or null,
// and values each method's own checks refuse, for each layer of Rex that
// words them: its API layer ("netapi: decoding args"), a session
// method's decoding and schema ("decoding input", "validating input")
// and checks ("input: validating"), a method that acts as its caller
// ("client ... request"), a block method's, and handlers of their own.
func inputErrorSteps() []call {
	long := strings.Repeat("x", 129)
	layer := `"layer:01a23af2-0000-7000-8000-00000000000a"`
	steps := []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.create", `{"label":"other"}`},
	}
	for _, s := range []call{
		// Go's JSON errors, naming Rex's types, in each layer.
		{actor, "session.create", `{"label":7}`},
		{actor, "session.create", `{"initial_windows":7}`},
		{actor, "block.close", `{"session_id":"session#1","keep_last":"x"}`},
		{actor, "block.close", `{"session_id":"session#1","window_id":7}`},
		{actor, "focus_history.reverse", `{"session_id":"session#1","cursor":"x"}`},
		{actor, "target.complete", `{"kinds":["session"],"scope":7}`},
		{actor, "client.list", `{"kinds":7}`},
		{actor, "server.stop", `{"if_idle":"x"}`},
		{actor, "hosts.remove", `{"id":7}`},
		{actor, "session.bootstrap", `{"event_scope":"all","attach_session_ids":7}`},
		{actor, "session.view", `{"session_id":7}`},
		{actor, "session.close_window", `{"session_id":"session#1","undoable_for_secs":"x"}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":7}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":7}`},
		{actor, "session.new_split", `{"session_id":"session#1","focus":"y","ratio":"x"}`},
		{actor, "session.own_block", `{"session_id":"session#1","block_ids":[7]}`},
		{actor, "client.action", `{"session_id":"session#1","action":7}`},
		{actor, "client.key", `{"session_id":"session#1","key":7}`},
		{actor, "client.set_script", `{"scripts":7}`},
		{actor, "client.keymap", `{"server_actions":7}`},
		{actor, "client.set_label", `{"client_id":7}`},
		{actor, "data.connect", `{"session_id":"session#1","data_ref_id":7}`},
		{actor, "session.new_window", `{"session_id":"session#1","idempotency_key":7}`},
		// Fields missing or null.
		{actor, "session.close_layer", `{"session_id":"session#1"}`},
		{actor, "session.move_block", `{"session_id":"session#1"}`},
		{actor, "session.new_block", `{"session_id":"session#1","flavor":null}`},
		{actor, "session.resize_pane", `{"session_id":"session#1","direction":"horizontal","before_block_id":"block#1","after_block_id":"block#1","ratio":null}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":null}`},
		{actor, "session.describe_block", `{"session_id":"session#1","block_id":null}`},
		{actor, "session.set_block_label", `{"session_id":"session#1"}`},
		{actor, "session.new_window", `{"session_id":"session#1"}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":null}`},
		{actor, "session.detach", `{}`},
		{actor, "client.inspect", `{}`},
		{actor, "client.reply", `{"call_id":null}`},
		{actor, "client.set_script", `{"scripts":null}`},
		{actor, "client.set_script", `{"scripts":[{}]}`},
		{actor, "block.method", `{}`},
		{actor, "block.method", `{"block_id":"block#1"}`},
		{actor, tm("pwd"), `{}`},
		{actor, "block.event", `{"session_id":"session#1"}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":7}`},
		{actor, "block.event", `{"session_id":"session#1","block_id":"block#1","event":{}}`},
		{actor, "data.connect", `{"session_id":"session#1"}`},
		{actor, "session.attach_all", `{}`},
		{actor, "target.resolve", `{}`},
		{actor, "target.resolve", `{"kinds":["session"]}`},
		{actor, "hosts.put", `{}`},
		{actor, "hosts.put", `{"host":null}`},
		// Rex's types that decode themselves.
		{actor, "session.float_block", `{"session_id":"session#1","block_id":"block#1","bounds":true}`},
		{actor, "session.float_block", `{"session_id":"session#1","block_id":"block#1","bounds":[1,2]}`},
		{actor, "session.float_block", `{"session_id":"session#1","block_id":"block#1","bounds":["a",1,2,3]}`},
		{actor, "session.float_block", `{"session_id":"session#1","block_id":"block#1","bounds":{"x":"a","y":1,"w":1,"h":1}}`},
		{actor, "session.float_block", `{"session_id":"session#1","block_id":"block#1","bounds":{"x":1}}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"x"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":null}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"x","layout":{}}`},
		{actor, "session.move_block", `{"session_id":"session#1","block_id":"block#1","anchor_block_id":"block#1","direction":"x"}`},
		// Each method's own checks.
		{actor, "session.move_window", `{"session_id":"session#1","window_id":"window#1","before_window_id":"window#1"}`},
		{actor, "session.transfer_window", `{"session_id":"session#1","window_id":"window#1","to_session_id":"session#1"}`},
		{actor, "session.move", `{"session_id":"session#1","before_session_id":"session#1"}`},
		{actor, "session.resize_pane", `{"session_id":"session#1","direction":"horizontal","before_block_id":"block#1","after_block_id":"block#1","ratio":0}`},
		{actor, "session.swap_blocks", `{"session_id":"session#1","block_id":"block#1","other_block_id":"block#1"}`},
		{actor, "session.move_block", `{"session_id":"session#1","block_id":"block#1","anchor_block_id":"block#1"}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","ratio":2,"layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","anchor_id":"block#1","window_id":"window#1","layout":` + sh + `}`},
		{actor, "session.own_block", `{"session_id":"session#1","mode":"x"}`},
		{actor, "session.set_layer_state", `{"session_id":"session#1","layer_id":` + layer + `,"state":"x"}`},
		{actor, "session.new_block", `{"session_id":"session#1","flavor":"x"}`},
		{actor, "session.new_block", `{"session_id":"session#1","flavor":"a.b"}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":{}}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":{"split":{"direction":"horizontal","ratio":0.5,"before":{},"after":` + sh + `}}}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":{"split":{"direction":"horizontal","ratio":0.5,"before":` + sh + `}}}`},
		{actor, "session.set_label", `{"session_id":"session#1","label":"` + long + `"}`},
		{actor, "session.set_window_label", `{"session_id":"session#1","window_id":"window#1","label":"a\tb"}`},
		{actor, "session.create", `{"label":"` + long + `"}`},
		{actor, "session.create", `{"initial_windows":[{"layout":{}}]}`},
		{actor, "session.create", `{"initial_windows":[{"window_label":"` + long + `","layout":` + sh + `}]}`},
		{actor, "session.attach_all", `{"event_scope":"x"}`},
		{actor, "target.resolve", `{"kinds":["x"],"queries":["a"]}`},
		{actor, "target.resolve", `{"kinds":["session","session"],"queries":["a"]}`},
		{actor, "target.resolve", `{"kinds":["client","session"],"queries":["a"]}`},
		{actor, "client.action", `{"session_id":"session#1","action":"com.superlogical.terminal.copy"}`},
		{actor, "client.action", `{"session_id":"session#1","action":"block.copy"}`},
		{actor, "hosts.remove", `{"id":"x"}`},
		// A block method's.
		{actor, tm("resize"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
		{actor, tm("format"), `{"session_id":"session#1","block_id":"block#1","args":{"format":7}}`},
		{actor, tm("blob_read"), `{"session_id":"session#1","block_id":"block#1","args":7}`},
		{actor, tm("set_theme"), `{"session_id":"session#1","block_id":"block#1","args":{"palette":7}}`},
	} {
		s.method += " message"
		steps = append(steps, s)
	}
	return steps
}

// zombieLayout is a block whose program holds the terminal until a line
// is typed, then gives it to a child of its own process group once the
// child has exited, never reaping it.
var zombieLayout = `{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["` + perl + `","-e",` +
	`"use POSIX; $SIG{TTOU} = 'IGNORE'; my $done = 0; $SIG{CHLD} = sub { $done = 1 }; my $line = <STDIN>; my $p = fork; if (!$p) { setpgid(0, 0); exit 0 } setpgid($p, $p); select(undef, undef, undef, 0.01) until $done; tcsetpgrp(0, $p); print \"READY\\n\"; sleep 600"` +
	`],"cwd":"/tmp","size":{"columns":40,"rows":10}}}}`

// reapedLayout is zombieLayout with the child reaped: the terminal's
// foreground is a process group none of whose processes is left, as a
// shell's is while the rest of a pipeline outlives its first command.
var reapedLayout = `{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["` + perl + `","-e",` +
	`"use POSIX; $SIG{TTOU} = 'IGNORE'; my $line = <STDIN>; pipe(my $r, my $w); my $p = fork; if (!$p) { close $w; setpgid(0, 0); <$r>; POSIX::_exit(0) } close $r; setpgid($p, $p); tcsetpgrp(0, $p); close $w; waitpid($p, 0); print \"READY\\n\"; sleep 600"` +
	`],"cwd":"/tmp","size":{"columns":40,"rows":10}}}}`
