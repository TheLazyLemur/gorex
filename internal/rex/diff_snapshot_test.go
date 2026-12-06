//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// snapshotSteps print, once a line is typed, a screen with a title,
// scrollback, colours, wide characters, prompts OSC 133 marks (at its
// first row, in the scrollback, and its last) and a cursor mid-line,
// then wait. Its title says when it is ready for the line: echo is off,
// and the terminal raw, so each line ends in CR LF.
var snapshotSteps = func() []string {
	screen := "\x1b]2;diff\a\x1b]133;A\a$ \x1b]133;B\aloop\r\n\x1b]133;C\a"
	for i := range 30 {
		screen += fmt.Sprintf("line %d \x1b[1;3%dmcolour\x1b[0m\r\n", i, i%8)
	}
	screen += "wide: 日本 é\r\n\x1b]133;D;0\a\x1b]133;A\a$ \x1b]133;B\aEND"
	return []string{"raw", "print", "\x1b]2;ready\a", "readline", "print", screen, "sleep", "600"}
}()

// wsReader reads a data connection's messages as one stream of bytes.
type wsReader struct {
	ws   *websocket.Conn
	rest []byte
}

func (r *wsReader) Read(p []byte) (int, error) {
	for len(r.rest) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, b, err := r.ws.Read(ctx)
		cancel()
		if err != nil {
			return 0, err
		}
		r.rest = b
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}

// streamSnapshot runs snapshotSteps in a 40×10 block of a new session
// on the server Dial reaches, and returns the snapshot a stream of it
// starts with, once the script printed all it prints.
func streamSnapshot(t *testing.T) []byte {
	t.Helper()
	c, err := Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var sess struct {
		ID string `json:"session_id"`
	}
	var win struct {
		BlockIDs []string `json:"block_ids"`
	}
	layout := `{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":` + standinJSON(snapshotSteps...) + `,"cwd":` + jsonString(testWork) + `}}}`
	steps := []struct {
		method string
		args   any
		out    any
	}{
		{"session.create", map[string]any{"label": "snapshot"}, &sess},
		{"session.attach", func() any { return map[string]any{"session_id": sess.ID} }, nil},
		{"session.new_window", func() any { return map[string]any{"session_id": sess.ID, "layout": jsonValue([]byte(layout))} }, &win},
		{TerminalCreator + ".resize", func() any {
			return map[string]any{"session_id": sess.ID, "block_id": win.BlockIDs[0], "args": map[string]int{"columns": 40, "rows": 10}}
		}, nil},
	}
	for _, s := range steps {
		args := s.args
		if f, ok := args.(func() any); ok {
			args = f()
		}
		if err := c.Call(s.method, args, s.out); err != nil {
			t.Fatalf("%s: %v", s.method, err)
		}
	}
	// A line typed before echo is off would show.
	in := map[string]any{"session_id": sess.ID, "block_id": win.BlockIDs[0]}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var title struct {
			Title string `json:"title"`
		}
		if err := c.Call(TerminalCreator+".title", in, &title); err != nil {
			t.Fatal(err)
		}
		if title.Title == "ready" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the script did not get ready: its title is %q", title.Title)
		}
	}
	if err := c.Call(TerminalCreator+".write", map[string]any{"session_id": sess.ID, "block_id": win.BlockIDs[0], "args": map[string]string{"data": "\n"}}, nil); err != nil {
		t.Fatal(err)
	}
	// The script has printed all it prints once a snapshot shows END.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		snap, screen := takeSnapshot(t, c, sess.ID, win.BlockIDs[0])
		if bytes.Contains(screen, []byte("END")) {
			return snap
		}
		if time.Now().After(deadline) {
			t.Fatalf("the snapshot's screen lacks what the script printed: %q", screen)
		}
	}
}

// takeSnapshot opens a stream of a block and returns the snapshot it
// starts with, and the screen that snapshot holds.
func takeSnapshot(t *testing.T, c *Client, session, block string) (snap, screen []byte) {
	t.Helper()
	var tk struct {
		Ticket string `json:"ticket"`
	}
	if err := c.Call("data.connect", map[string]any{"session_id": session, "block_id": block, "data_ref_id": "terminal", "subprotocol": terminalProtocol}, &tk); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(tk.Ticket)
	ws, _, _, err := c.dialData(append([]byte{msgHello}, raw...))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	var buf bytes.Buffer
	n, screen, _, err := restoreScreen(io.TeeReader(&wsReader{ws: ws}, &buf))
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()[:n], screen
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestDifferentialSnapshot prints the same in a block of the same size
// on a throwaway Rex and on GoRex: the snapshots their streams start
// with are the same bytes.
func TestDifferentialSnapshot(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server
	rexDir := startRex(t)
	ourDir := testDir(t)

	// when
	// ... each runs the script in a 40×10 block and streams it
	t.Setenv("GOREX_DIR", rexDir)
	theirs := streamSnapshot(t)
	c, _ := serve(t, ourDir)
	defer c.Shutdown()
	ours := streamSnapshot(t)

	// then
	// ... the snapshots are byte for byte the same
	if !bytes.Equal(theirs, ours) {
		i := 0
		for i < min(len(theirs), len(ours)) && theirs[i] == ours[i] {
			i++
		}
		t.Errorf("the snapshots differ from byte %d: Rex's has %d bytes, GoRex's %d\n  Rex:   % x\n  GoRex: % x",
			i, len(theirs), len(ours), theirs[i:min(len(theirs), i+64)], ours[i:min(len(ours), i+64)])
	}
}
