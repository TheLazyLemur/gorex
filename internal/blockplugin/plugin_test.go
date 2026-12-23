//go:build unix

package blockplugin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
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
	in := bufio.NewReader(os.NewFile(3, "rex-plugin-in"))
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
		case "stderr":
			fmt.Fprintln(os.Stderr, arg)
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
	hello.DataEndpoint = filepath.Join(shortDir(t), "0.sock")
	p, err := Start(Config{
		Command:   []string{os.Args[0]},
		Env:       []string{fakeEnv + "=" + script, fakeLogEnv + "=" + log},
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
	term.Close()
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
	helloTimeout = 300 * time.Millisecond
	t.Cleanup(func() { helloTimeout = 10 * time.Second })
	tests := []struct {
		name   string
		script []string
		want   string
	}{
		{"refused", []string{">", `< {"type":"bye","reason":"the plugin's block creators are not valid: the plugin offers no block creators"}`},
			"the plugin refused to start: the plugin's block creators are not valid: the plugin offers no block creators"},
		{"newer", []string{">", `< {"type":"welcome","api_revision":99,"creators":[{"name":"com.example.f"}]}`, "wait"},
			"plugin protocol version mismatch: the host speaks API revisions 0..64 and the plugin chose 99 (the plugin and Rex are probably different versions, so update Rex)"},
		{"exited", []string{">", "stderr going away", "exit 3"},
			"the plugin closed its pipe without saying goodbye (exit status 3)"},
		{"silent", []string{">", "wait"},
			"the plugin did not answer hello in time (300ms)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// given
			// ... a plugin that answers hello as the script says
			script := writeScript(t, tt.script...)

			// when
			// ... GoRex starts it
			_, _, err := startFake(t, script, Hello{APIRevision: 64, Name: tt.name}, nil)

			// then
			// ... it fails as Rex does
			if err == nil || err.Error() != tt.want {
				t.Errorf("Start = %v, want %s", err, tt.want)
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
	_, err := Start(Config{Command: []string{"/bin/true"}, Hello: Hello{DataEndpoint: path}})

	// then
	// ... it refuses, as Rex does
	if err == nil || !strings.HasPrefix(err.Error(), fmt.Sprintf("the data stream socket path %q is 208 bytes, longer than the ", path)) {
		t.Errorf("Start = %v", err)
	}
}
