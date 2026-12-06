//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"runtime"
	"testing"
	"time"
)

// TestMessagesAtGround splits a program's escape sequence around a
// resize: Rex's messages wait for the sequence to end, a stream that
// starts inside it finishes it, and the program's exit comes last.
func TestMessagesAtGround(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Windows pseudoconsole passes on no escape sequence until it is whole")
	}
	// given
	// ... a program that waits for a line, prints the start of an escape
	// sequence, waits for another, then ends it and exits, its first
	// line sent once a stream is open, so that the start is in the stream
	// and not in its snapshot
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	var sess struct {
		ID      string `json:"session_id"`
		Windows []struct {
			BlockIDs []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: standin("raw", "readline", "print", "\x1b[3", "readline", "print", "1mX"), Dir: testWork}}}
	if err := c.Call("session.create", map[string]any{"initial_windows": []map[string]any{{"layout": layout}}}, &sess); err != nil {
		t.Fatal(err)
	}
	block := sess.Windows[0].BlockIDs[0]
	if err := c.Call("session.attach", map[string]any{"session_id": sess.ID}, nil); err != nil {
		t.Fatal(err)
	}
	var tk struct {
		Ticket string `json:"ticket"`
	}
	if err := c.Call("data.connect", map[string]any{"session_id": sess.ID, "block_id": block, "data_ref_id": "terminal", "subprotocol": terminalProtocol}, &tk); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(tk.Ticket)
	ws, _, nonce, err := c.dialData(append([]byte{msgHello}, raw...))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Call(TerminalCreator+".write", map[string]any{"session_id": sess.ID, "block_id": block, "args": map[string]string{"data": "\n"}}, nil); err != nil {
		t.Fatal(err)
	}
	var got []byte
	readUntil(t, ws, &got, []byte("\x1b[3"))

	// when
	// ... the block is resized and a second client's stream opens inside the sequence, then the program ends it
	if err := c.Call(TerminalCreator+".resize", map[string]any{"session_id": sess.ID, "block_id": block, "args": map[string]int{"columns": 100, "rows": 30}}, nil); err != nil {
		t.Fatal(err)
	}
	c2, err := Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if err := c2.Call("session.attach", map[string]any{"session_id": sess.ID}, nil); err != nil {
		t.Fatal(err)
	}
	s := c2.Stream(sess.ID, block, 100, 30)
	s.Resize(100, 30)
	if err := c.Call(TerminalCreator+".write", map[string]any{"session_id": sess.ID, "block_id": block, "args": map[string]string{"data": "\n"}}, nil); err != nil {
		t.Fatal(err)
	}
	readUntil(t, ws, &got, []byte(`"type":"child_exited"`))
	var out bytes.Buffer
	deadline := time.Now().Add(5 * time.Second)
	for !bytes.Contains(out.Bytes(), []byte("X")) && time.Now().Before(deadline) {
		if _, err := io.CopyN(&out, s, 1); err != nil {
			break
		}
	}

	// then
	// ... the resize waits until the sequence ends, the exit follows the program's last byte, and the second stream shows the whole sequence
	n, _, _, err := restoreScreen(bytes.NewReader(got))
	if err != nil {
		t.Fatal(err)
	}
	resize := fmt.Sprintf("\x1b_rex1;%d;{\"type\":\"resize\",\"cols\":100,\"rows\":30,\"cell_width_px\":8,\"cell_height_px\":16,\"owner\":null}\x1b\\", nonce)
	exit := fmt.Sprintf("\x1b_rex1;%d;{\"type\":\"child_exited\",\"exit_code\":0}\x1b\\", nonce)
	if want := "\x1b[31m" + resize + "X" + exit; !bytes.HasSuffix(got[n:], []byte(want)) {
		t.Errorf("after the snapshot the stream has %q, want it to end %q", got[n:], want)
	}
	if !bytes.Contains(out.Bytes(), []byte("\x1b[31mX")) {
		t.Errorf("the second stream gave %q, want the whole sequence in it", out.Bytes())
	}
}
