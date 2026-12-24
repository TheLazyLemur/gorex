//go:build unix

package blockplugin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The test binary plays a plugin when fakeEnv names a script.
const (
	fakeEnv    = "GOREX_FAKE_PLUGIN"
	fakeLogEnv = "GOREX_FAKE_PLUGIN_LOG"
)

func TestMain(m *testing.M) {
	if script := os.Getenv(fakeEnv); script != "" {
		os.Exit(fake(script, os.Getenv(fakeLogEnv)))
	}
	os.Exit(m.Run())
}

// fake plays the plugin's side of a script in testdata/session.txt's
// form: it sends the < lines, and logs what it reads at the > lines.
func fake(script, logPath string) int {
	inFile := os.NewFile(3, "rex-plugin-in")
	in := bufio.NewReader(inFile)
	out := os.NewFile(4, "rex-plugin-out")
	log, err := os.Create(logPath)
	if err != nil {
		return 10
	}
	var endpoint string
	var token []byte
	var data net.Conn
	for _, l := range scriptLines(script) {
		op, arg, _ := strings.Cut(l, " ")
		switch op {
		case ">":
			got, err := in.ReadBytes('\n')
			if err != nil {
				return 11
			}
			log.Write(got)
			var m struct {
				DataEndpoint string `json:"data_endpoint"`
				Token        string `json:"token"`
			}
			json.Unmarshal(got, &m)
			if m.DataEndpoint != "" {
				endpoint = m.DataEndpoint
			}
			if m.Token != "" {
				token, _ = base64.RawURLEncoding.DecodeString(m.Token)
			}
		case "<":
			out.Write([]byte(arg + "\n"))
		case "<dial":
			if data, err = net.Dial("unix", endpoint); err != nil {
				return 12
			}
			data.Write(append([]byte{dataHeaderVersion}, token...))
		case "<d":
			b, _ := hex.DecodeString(arg)
			data.Write(b)
		case ">d":
			b := make([]byte, len(arg)/2)
			if _, err := io.ReadFull(data, b); err != nil {
				return 13
			}
			fmt.Fprintf(log, "d %x\n", b)
		case "<dialbad": // a connection with a token it was not given
			bad, err := net.Dial("unix", endpoint)
			if err != nil {
				return 12
			}
			bad.Write(append([]byte{dataHeaderVersion}, make([]byte, tokenSize)...))
			bad.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, err = bad.Read(make([]byte, 1))
			fmt.Fprintf(log, "bad token: %v\n", err)
		case "child": // leaves a process that holds its pipes
			c := exec.Command("sleep", "60")
			c.ExtraFiles = []*os.File{inFile, out}
			if c.Start() != nil {
				return 14
			}
		case "daemon": // leaves a process in a group of its own that prints until it can't, and then makes the file
			c := exec.Command("sh", "-c", `trap "" PIPE; while echo here 2>/dev/null; do sleep 0.05; done; : > "$1"`, "sh", arg)
			c.Stdout, c.SysProcAttr = os.Stdout, &syscall.SysProcAttr{Setpgid: true}
			if c.Start() != nil {
				return 16
			}
		case "hang":
			time.Sleep(time.Hour)
		case "regroup": // moves to the group of the program that started it
			group, err := syscall.Getpgid(os.Getppid())
			if err != nil || syscall.Setpgid(0, group) != nil {
				return 15
			}
		case "times": // the line after the count, that often
			n, line, _ := strings.Cut(arg, " ")
			count, _ := strconv.Atoi(n)
			out.Write([]byte(strings.Repeat(line+"\n", count)))
		case "stderr":
			fmt.Fprintln(os.Stderr, strings.ReplaceAll(arg, "\\e", "\x1b"))
		case "stdout":
			fmt.Fprintln(os.Stdout, arg)
		case "wait":
			io.Copy(io.Discard, in)
		case "exit":
			n, _ := strconv.Atoi(arg)
			return n
		}
	}
	return 0
}

// scriptLines is a script's lines, without comments and blank lines.
func scriptLines(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	return lines
}

// writeScript writes a fake plugin's script.
func writeScript(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "script.txt")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// shortDir is a directory with a path short enough for a Unix socket.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "bp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// startFake starts the test binary as a plugin playing script, and
// returns it with the file where it logs what it read.
func startFake(t *testing.T, script string, hello Hello, onMessage func(Message)) (*Plugin, string, error) {
	t.Helper()
	log := filepath.Join(t.TempDir(), "read.log")
	script, err := filepath.Abs(script) // the plugin runs in a directory of its own
	if err != nil {
		t.Fatal(err)
	}
	if hello.StateDir == "" {
		hello.StateDir = t.TempDir()
	}
	if hello.DataEndpoint == "" {
		hello.DataEndpoint = filepath.Join(shortDir(t), "0.sock")
	}
	p, err := Start(context.Background(), Config{
		Command:   []string{os.Args[0]},
		Env:       append(os.Environ(), fakeEnv+"="+script, fakeLogEnv+"="+log),
		Hello:     hello,
		OnMessage: onMessage,
	})
	if p != nil {
		t.Cleanup(func() { p.Shutdown(time.Second) })
	}
	return p, log, err
}

// transcript is testdata/session.txt: next decodes its server lines in
// turn.
type transcript struct {
	lines []string
	at    int
}

// next is the next line from the server to the plugin of type T.
func next[T Message](t *testing.T, tr *transcript) T {
	t.Helper()
	for ; tr.at < len(tr.lines); tr.at++ {
		arg, ok := strings.CutPrefix(tr.lines[tr.at], "> ")
		if !ok {
			continue
		}
		m, err := Decode([]byte(arg))
		if err != nil {
			t.Fatal(err)
		}
		if v, ok := m.(T); ok {
			tr.at++
			return v
		}
	}
	t.Fatalf("the transcript has no more %T", *new(T))
	panic("unreachable")
}

// varies is what differs from run to run of a session.
var varies = regexp.MustCompile(`"(token|data_endpoint)":"[^"]*"`)

// serverSide is what the plugin read at the script's > lines, as the
// fake logs it.
func serverSide(lines []string) string {
	var b strings.Builder
	for _, l := range lines {
		if arg, ok := strings.CutPrefix(l, "> "); ok {
			b.WriteString(arg + "\n")
		}
		if arg, ok := strings.CutPrefix(l, ">d "); ok {
			b.WriteString("d " + arg + "\n")
		}
	}
	return varies.ReplaceAllString(b.String(), `"$1":"…"`)
}

// pluginOutput is the terminal output at the script's <d lines.
func pluginOutput(t *testing.T, lines []string) []byte {
	t.Helper()
	var out []byte
	for _, l := range lines {
		if arg, ok := strings.CutPrefix(l, "<d "); ok {
			b, err := hex.DecodeString(arg)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, b...)
		}
	}
	return out
}

func TestSessionMatchesRex(t *testing.T) {
	// given
	// ... a fake plugin playing the plugin's side of a session recorded from Rex
	script := "testdata/session.txt"
	tr := &transcript{lines: scriptLines(script)}
	heard := make(chan Message, 8)
	p, log, err := startFake(t, script, *next[*Hello](t, tr), func(m Message) { heard <- m })
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// when
	// ... GoRex sends the server's side of the same session
	_, pingErr := p.Request(ctx, next[*Ping](t, tr))
	_, restoreErr := p.Request(ctx, next[*BlockRestore](t, tr))
	_, createErr := p.Request(ctx, next[*BlockCreate](t, tr))
	p.Send(next[*BlockEvent](t, tr))
	eventAck := <-heard
	_, bumpErr := p.Request(ctx, next[*BlockCall](t, tr))
	got, getErr := p.Request(ctx, next[*BlockCall](t, tr))
	term, openErr := p.OpenTerminal(ctx, next[*TerminalOpen](t, tr))
	if openErr != nil {
		t.Fatal(openErr)
	}
	term.Input([]byte("j"))
	action := <-heard
	term.Input([]byte("\x1b[?997;1n"))
	p.Send(next[*Ack](t, tr))
	p.Send(next[*BlockEvent](t, tr))
	nameAck := <-heard
	term.Resize(TerminalSize{Columns: 100, Rows: 30, CellWidth: 8, CellHeight: 16})
	term.Input([]byte("\x1b[200~hi\x1b[201~\r"))
	output := make([]byte, len(pluginOutput(t, tr.lines)))
	_, readErr := io.ReadFull(term, output)
	_, boomErr := p.Request(ctx, next[*BlockCall](t, tr))
	_, snapshotErr := p.Request(ctx, next[*BlockSnapshot](t, tr))
	term.Stop()
	term.Cancel()
	closed := <-heard
	_, closeErr := p.Request(ctx, next[*BlockClose](t, tr))
	p.Send(next[*Stopping](t, tr))
	shutdownErr := p.Shutdown(time.Second)

	// then
	// ... the plugin read what Rex sent it, and GoRex got what the plugin answered
	read, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := varies.ReplaceAllString(string(read), `"$1":"…"`), serverSide(tr.lines); got != want {
		t.Errorf("the plugin read\n%s\nwant\n%s", got, want)
	}
	for name, err := range map[string]error{"ping": pingErr, "restore": restoreErr, "create": createErr, "bump": bumpErr, "get": getErr, "read": readErr, "snapshot": snapshotErr, "close": closeErr, "shutdown": shutdownErr} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if string(got) != `{"n":1}` {
		t.Errorf("get = %s, want {\"n\":1}", got)
	}
	if boomErr == nil || boomErr.Error() != "counter_mod.lua:13: boom" || boomErr.(*Error).Code != "internal" {
		t.Errorf("boom = %#v, want the internal error counter_mod.lua:13: boom", boomErr)
	}
	if !bytes.Equal(output, pluginOutput(t, tr.lines)) {
		t.Errorf("terminal output %q, want %q", output, pluginOutput(t, tr.lines))
	}
	var heardLines strings.Builder
	for _, m := range []Message{eventAck, action, nameAck, closed} {
		b, err := Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		heardLines.Write(b)
	}
	if want := `{"type":"ack","block_id":"block:01a2a21b-9037-7683-a16b-164c7b065de5","seq":1}
{"type":"block.action","block_id":"block:01a2a21b-9037-7683-a16b-164c7b065de5","seq":1,"action":{"type":"event","payload":{"name":"changed","payload":{"n":2}}}}
{"type":"ack","block_id":"block:01a2a21b-9037-7683-a16b-164c7b065de5","seq":16}
{"type":"data.closed","block_id":"block:01a2a21b-9037-7683-a16b-164c7b065de5","stream_id":4,"code":1,"count":250,"message":"context canceled","terminal_result":"failed"}
`; heardLines.String() != want {
		t.Errorf("heard\n%s\nwant\n%s", heardLines.String(), want)
	}
}

// recordedLines is every JSON line of the recordings in testdata.
func recordedLines() []string {
	var lines []string
	for _, l := range append(scriptLines("testdata/messages.txt"), scriptLines("testdata/session.txt")...) {
		if i := strings.Index(l, "{"); i >= 0 {
			lines = append(lines, l[i:])
		}
	}
	return lines
}

func TestEncodeWritesRexLines(t *testing.T) {
	// given
	// ... every line recorded between Rex and its Lua module plugin
	lines := recordedLines()

	// when
	// ... each is decoded and encoded again
	var got strings.Builder
	for _, l := range lines {
		m, err := Decode([]byte(l))
		if err != nil {
			t.Fatal(err)
		}
		b, err := Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		got.Write(b)
	}

	// then
	// ... the bytes are Rex's
	if want := strings.Join(lines, "\n") + "\n"; got.String() != want {
		t.Errorf("encoded\n%s\nwant\n%s", got.String(), want)
	}
}

func TestStartFails(t *testing.T) {
	tests := []struct {
		name    string
		script  []string
		timeout time.Duration
		want    string
	}{
		{"refused", []string{">", `< {"type":"bye","reason":"the plugin's block creators are not valid: the plugin offers no block creators"}`}, 10 * time.Second,
			"the plugin refused to start: the plugin's block creators are not valid: the plugin offers no block creators"},
		{"newer", []string{">", `< {"type":"welcome","api_revision":99,"creators":[{"name":"com.example.f"}]}`, "wait"}, 10 * time.Second,
			"plugin protocol version mismatch: the host speaks API revisions 0..64 and the plugin chose 99 (the plugin and Rex are probably different versions, so update Rex)"},
		{"exited", []string{">", "stderr going away", "exit 3"}, 10 * time.Second,
			"the plugin closed its pipe without saying goodbye (exit status 3)"},
		{"silent", []string{">", "wait"}, 300 * time.Millisecond,
			"the plugin did not answer hello in time (300ms) (signal: killed)"},
		{"silent with a child", []string{"child", "hang"}, 300 * time.Millisecond,
			"the plugin did not answer hello in time (300ms) (signal: killed)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// given
			// ... a plugin that answers hello as the script says
			helloTimeout = tt.timeout
			t.Cleanup(func() { helloTimeout = 10 * time.Second })
			script := writeScript(t, tt.script...)
			endpoint := filepath.Join(shortDir(t), "0.sock")

			// when
			// ... GoRex starts it
			err := within(t, 5*time.Second, func() error {
				_, _, err := startFake(t, script, Hello{APIRevision: 64, Name: tt.name, DataEndpoint: endpoint}, nil)
				return err
			})

			// then
			// ... it fails as Rex does, and nothing of it is left listening
			if err == nil || err.Error() != tt.want {
				t.Errorf("Start = %v, want %s", err, tt.want)
			}
			if _, err := os.Stat(endpoint); !os.IsNotExist(err) {
				t.Errorf("the data socket is still there: %v", err)
			}
		})
	}
}

func TestStartSkipsLinesItCannotUse(t *testing.T) {
	// given
	// ... a plugin that writes a line that is not JSON and a stray reply before its welcome
	script := writeScript(t, ">", "< not json", `< {"type":"reply","id":1}`, `< {"type":"welcome","api_revision":64,"creators":[{"name":"com.example.f"}]}`, "> ", `< {"type":"bye","reason":"shutdown"}`)

	// when
	// ... GoRex starts it
	p, _, err := startFake(t, script, Hello{APIRevision: 64, Name: "skips"}, nil)

	// then
	// ... it starts, as Rex's does, with the welcome's catalog
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Welcome().Creators[0].Name; got != "com.example.f" {
		t.Errorf("creator %q, want com.example.f", got)
	}
}

func TestStartRefusesALongDataPath(t *testing.T) {
	// given
	// ... a data endpoint longer than a Unix socket's path can be
	path := "/" + strings.Repeat("d", 200) + "/0.sock"

	// when
	// ... GoRex starts a plugin with it
	_, err := Start(context.Background(), Config{Command: []string{"/bin/true"}, Hello: Hello{DataEndpoint: path}})

	// then
	// ... it refuses, as Rex does
	if err == nil || !strings.HasPrefix(err.Error(), fmt.Sprintf("the data stream socket path %q is 208 bytes, longer than the ", path)) {
		t.Errorf("Start = %v", err)
	}
}

// welcome is a fake plugin's welcome line.
const welcome = `< {"type":"welcome","api_revision":64,"creators":[{"name":"com.example.f"}]}`

// within fails the test when f has not returned in time.
func within[T any](t *testing.T, d time.Duration, f func() T) T {
	t.Helper()
	ch := make(chan T, 1)
	go func() { ch <- f() }()
	select {
	case v := <-ch:
		return v
	case <-time.After(d):
		t.Fatalf("still waiting after %s", d)
		panic("unreachable")
	}
}

func TestRepliesReachTheirRequest(t *testing.T) {
	// given
	// ... a plugin that answers the first request late, and the second three times
	script := writeScript(t, ">", welcome, ">", ">", ">", // the third is the first's cancel
		`< {"type":"reply","id":1,"result":1}`,
		"< {\"type\":\"reply\",\"id\":2,\"result\":\"2\xff\"}", `< {"type":"reply","id":2,"result":2}`, `< {"type":"reply","id":2,"result":2}`,
		">", `< {"type":"bye","reason":"shutdown"}`)
	p, log, err := startFake(t, script, Hello{APIRevision: 64, Name: "replies"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// when
	// ... the first request gives up before its reply, then a second is made
	_, firstErr := p.Request(context.Background(), &Ping{RequestHeader{TimeoutMS: 100}})
	second, secondErr := p.Request(context.Background(), &Ping{})
	shutdownErr := within(t, 5*time.Second, func() error { return p.Shutdown(time.Second) })

	// then
	// ... the plugin heard that the first is not waited for, the second gets
	// its own reply, in valid UTF-8, and the plugin is still heard to its bye
	if read, _ := os.ReadFile(log); !strings.Contains(string(read), `{"type":"cancel","id":1,"cause":"deadline"}`) {
		t.Errorf("the plugin read %s, want a cancel of 1", read)
	}
	if firstErr != context.DeadlineExceeded {
		t.Errorf("first = %v, want %v", firstErr, context.DeadlineExceeded)
	}
	if secondErr != nil || string(second) != "\"2\uFFFD\"" {
		t.Errorf("second = %q, %v; want 2 and the replacement character", second, secondErr)
	}
	if shutdownErr != nil {
		t.Errorf("Shutdown = %v", shutdownErr)
	}
}

func TestAPluginThatStoppedReadingIsNotWaitedFor(t *testing.T) {
	// given
	// ... a plugin that stops reading after its welcome, and a pipe to it that a block event fills
	p, _, err := startFake(t, writeScript(t, ">", welcome, "hang"), Hello{APIRevision: 64, Name: "hung"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	go p.Send(&BlockEvent{BlockID: "block:1", Event: json.RawMessage(`"` + strings.Repeat("x", 1<<20) + `"`)})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	// when
	// ... GoRex makes a request with a deadline, then shuts it down
	requestErr := within(t, 5*time.Second, func() error { _, err := p.Request(ctx, &Ping{}); return err })
	shutdownErr := within(t, 5*time.Second, func() error { return p.Shutdown(200 * time.Millisecond) })

	// then
	// ... the request gives up at its deadline, and the plugin is killed after the grace
	if requestErr != context.DeadlineExceeded {
		t.Errorf("Request = %v, want %v", requestErr, context.DeadlineExceeded)
	}
	if want := "the plugin closed its pipe without saying goodbye (signal: killed)"; shutdownErr == nil || shutdownErr.Error() != want {
		t.Errorf("Shutdown = %v, want %s", shutdownErr, want)
	}
}

func TestAPluginThatNeverReadHelloIsNotWaitedFor(t *testing.T) {
	// given
	// ... a plugin that answers hello without reading it, and a hello that fills the pipe
	hello := Hello{APIRevision: 64, Name: "deaf", Settings: json.RawMessage(`"` + strings.Repeat("x", 1<<20) + `"`)}
	p, _, err := startFake(t, writeScript(t, welcome, "hang"), hello, nil)
	if err != nil {
		t.Fatal(err)
	}

	// when
	// ... GoRex asks whether it is alive
	err = within(t, 5*time.Second, func() error {
		_, err := p.Request(context.Background(), &Ping{RequestHeader{TimeoutMS: 200}})
		return err
	})

	// then
	// ... it learns that there was no answer
	if err != context.DeadlineExceeded {
		t.Errorf("Request = %v, want %v", err, context.DeadlineExceeded)
	}
}

func TestShutdownEndsAPluginThatLeftItsGroup(t *testing.T) {
	// given
	// ... a plugin that moved to another process group and ignores shutdown
	p, _, err := startFake(t, writeScript(t, ">", "regroup", welcome, "hang"), Hello{APIRevision: 64, Name: "moved"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// when
	// ... GoRex shuts it down
	err = within(t, 5*time.Second, func() error { return p.Shutdown(100 * time.Millisecond) })

	// then
	// ... it was killed
	if want := "the plugin closed its pipe without saying goodbye (signal: killed)"; err == nil || err.Error() != want {
		t.Errorf("Shutdown = %v, want %s", err, want)
	}
}

// TestProtocolBreaches checks which lines count against a plugin, and that
// Rex's limit of 20 in a minute ends it, as recorded from Rex.
func TestProtocolBreaches(t *testing.T) {
	long := strings.Repeat("q", MaxLine+1)
	tests := []struct {
		name, says string
		killed     bool
	}{
		{"19 lines that are no JSON", "times 19 junk", false},
		{"20 lines that are no JSON", "times 20 junk", true},
		{"20 replies to nothing", `times 20 {"type":"reply","id":999}`, true},
		{"20 more welcomes", "times 20 " + strings.TrimPrefix(welcome, "< "), true},
		{"20 actions of what is no block", `times 20 {"type":"block.action","block_id":"../x","seq":1,"action":{"type":"close"}}`, true},
		{"30 actions of a block it does not have", `times 30 {"type":"block.action","block_id":"block:00000000-0000-7000-8000-000000000000","seq":1,"action":{"type":"close"}}`, false},
		{"30 lines of an unknown type", `times 30 {"type":"zzz"}`, false},
		{"30 empty lines", "times 30 ", false},
		{"a line longer than the limit", "< " + long, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// given
			// ... a plugin that says them after its welcome, and then answers a ping
			script := writeScript(t, ">", welcome, tt.says, ">", `< {"type":"reply","id":1}`, "hang")
			p, _, err := startFake(t, script, Hello{APIRevision: 64, Name: "breaches"}, nil)
			if err != nil {
				t.Fatal(err)
			}

			// when
			// ... GoRex asks whether it is alive
			_, err = p.Request(context.Background(), &Ping{RequestHeader{TimeoutMS: 5000}})

			// then
			// ... it is, unless it was killed for them
			var flood *FloodError
			if killed := errors.As(err, &flood); killed != tt.killed || !killed && err != nil {
				t.Errorf("Request = %v, want killed %v", err, tt.killed)
			}
		})
	}
}

func TestAPluginThatSaysByeAndStaysIsKilled(t *testing.T) {
	// given
	// ... a plugin that says bye by itself, and a short wait after it
	was := byeGrace
	byeGrace = 100 * time.Millisecond
	t.Cleanup(func() { byeGrace = was })
	p, _, err := startFake(t, writeScript(t, ">", welcome, `< {"type":"bye","reason":"done"}`, "hang"), Hello{APIRevision: 64, Name: "stays"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// when
	// ... it does not exit
	within(t, 5*time.Second, func() error { <-p.Left(); <-p.Done(); return nil })
	state, reason := p.Exit()

	// then
	// ... it was killed, having left in good order
	if state != "signal: killed" || reason != "done" || p.Err() != nil {
		t.Errorf("Exit = %q, %q with %v; want a kill after its bye", state, reason, p.Err())
	}
}

func TestPluginOutputIsLogged(t *testing.T) {
	// given
	// ... a log, and a plugin that writes escape sequences, a line longer than the log takes and many lines
	var log lockedBuffer
	was := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(was) })
	lines := []string{`stderr a \e[31mRED\e]0;title` + "\a\r" + ` b \e]8;;http://x\e\link`, "stdout plain", "stdout " + strings.Repeat("q", 9000)}
	for range 40 {
		lines = append(lines, "stderr "+strings.Repeat("z", 1000))
	}

	// when
	// ... it has run
	p, _, err := startFake(t, writeScript(t, append(append([]string{">", welcome}, lines...), "exit 0")...), Hello{APIRevision: 64, Name: "loud"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Exit()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(log.String(), "dropped plugin output") && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}

	// then
	// ... each line is a record of its stream, without what drives a terminal, cut at 8 KiB, and no more than 16 KiB a second
	got := log.String()
	for _, want := range []string{`msg="a RED  b link" plugin=loud stream=stderr`, "msg=plain plugin=loud stream=stdout", "msg=" + strings.Repeat("q", maxOutputLine) + " plugin=loud stream=stdout"} {
		if !strings.Contains(got, want) {
			t.Errorf("the log lacks %.80s", want)
		}
	}
	if n := strings.Count(got, strings.Repeat("z", 1000)); n == 0 || n > 32 {
		t.Errorf("the log has %d of 40 lines of 1000 bytes", n)
	}
}

// lockedBuffer is a log that is written and read at once.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestAPluginsOutputIsClosedSoonAfterItExits(t *testing.T) {
	// given
	// ... a plugin that leaves a process outside its group holding its stdout
	stopped := filepath.Join(t.TempDir(), "stopped")
	p, _, err := startFake(t, writeScript(t, ">", welcome, "daemon "+stopped, "exit 0"), Hello{APIRevision: 64, Name: "daemon"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// when
	// ... the plugin has exited
	p.Exit()

	// then
	// ... that process can print no more, as recorded from Rex
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(stopped); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the plugin's output is still read")
		}
	}
}

func TestDoneWhenAPluginExitsLeavingAChild(t *testing.T) {
	// given
	// ... a plugin that leaves a process holding its pipes and exits
	p, _, err := startFake(t, writeScript(t, ">", welcome, "child", "exit 3"), Hello{APIRevision: 64, Name: "parent"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// when
	// ... GoRex waits for it to end
	err = within(t, 5*time.Second, p.Err)

	// then
	// ... it ended with its own exit
	if want := "the plugin closed its pipe without saying goodbye (exit status 3)"; err == nil || err.Error() != want {
		t.Errorf("Err = %v, want %s", err, want)
	}
}

func TestOpenTerminalRefusesAnotherToken(t *testing.T) {
	// given
	// ... a plugin that connects with a token it was not given before the one it was
	script := writeScript(t, ">", welcome, ">", "<dialbad", `< {"type":"reply","id":1}`, "<dial", ">", `< {"type":"bye","reason":"shutdown"}`)
	p, log, err := startFake(t, script, Hello{APIRevision: 64, Name: "tokens"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// when
	// ... GoRex opens a terminal UI
	_, openErr := p.OpenTerminal(context.Background(), &TerminalOpen{BlockID: "block:1", StreamID: 1})
	p.Shutdown(time.Second)

	// then
	// ... the wrong connection was closed, and the right one opened it
	if openErr != nil {
		t.Fatal(openErr)
	}
	read, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(read), "bad token: EOF\n") {
		t.Errorf("the plugin read\n%s\nwant the bad token's connection closed", read)
	}
}
