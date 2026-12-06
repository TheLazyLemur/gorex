//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// answerAll is a loopback TCP server that reads what each connection
// sends until it ends, then answers "got " and it and closes.
func answerAll(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b, _ := io.ReadAll(c)
				c.Write([]byte("got " + string(b)))
			}()
		}
	}()
	return ln.Addr().String()
}

// talk writes to a connection, ends what it sends, and reads what comes
// back until it ends.
func talk(c net.Conn, say string) string {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte(say))
	c.(interface{ CloseWrite() error }).CloseWrite()
	b, err := io.ReadAll(c)
	return fmt.Sprintf("%q %v", b, err)
}

// streamTalk is talk over a byte stream: it sends say, then the empty
// message that ends it, and reads to the stream's end and close.
func streamTalk(ws *websocket.Conn, say string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws.Write(ctx, websocket.MessageBinary, []byte(say))
	ws.Write(ctx, websocket.MessageBinary, nil)
	return readBytes(ws)
}

// tunnelTranscript runs tunnels through the server c is connected to,
// in dir, to target, and returns what each step gave, with what differs
// by server replaced.
func tunnelTranscript(t *testing.T, c *Client, dir, target string) string {
	t.Helper()
	var log strings.Builder
	requested := make(chan map[string]any, 4)
	c.OnEvent(func(e Event) {
		var v struct {
			Event struct {
				Type    string `json:"type"`
				Payload struct {
					Name    string         `json:"name"`
					Payload map[string]any `json:"payload"`
				} `json:"payload"`
			} `json:"event"`
		}
		if json.Unmarshal(e.Payload, &v) == nil && v.Event.Type == "block_event" && v.Event.Payload.Name == "connection_requested" {
			requested <- v.Event.Payload.Payload
		}
	})
	var sid struct {
		ID string `json:"session_id"`
	}
	must(t, c, "session.create", map[string]any{"label": "fwd"}, &sid)
	must(t, c, "session.attach", map[string]any{"session_id": sid.ID}, nil)
	host, port, _ := net.SplitHostPort(target)
	newBlock := func(flavor string, options map[string]any) string {
		var out struct {
			BlockID string `json:"block_id"`
		}
		err := c.Call("session.new_block", map[string]any{"session_id": sid.ID, "flavor": TunnelCreator + "." + flavor, "options": options}, &out)
		var ae *APIError
		if errors.As(err, &ae) {
			fmt.Fprintf(&log, "new %s %v: %s\n", flavor, options, ae.Code)
			return ""
		}
		if err != nil {
			t.Fatal(err)
		}
		return out.BlockID
	}
	// info of a block the server refused to make is none.
	info := func(block string) map[string]any {
		out := map[string]any{}
		if block == "" {
			return out
		}
		must(t, c, "block.method", map[string]any{"session_id": sid.ID, "block_id": block, "method": "info"}, &out)
		b, _ := json.Marshal(out)
		fmt.Fprintf(&log, "info: %s\n", b)
		return out
	}
	open := func(block, ref string) *websocket.Conn {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ws, err := c.OpenBytes(ctx, sid.ID, block, ref)
		if err != nil {
			t.Fatal(err)
		}
		return ws
	}

	// a dial tunnel to target, a connection through it, and its errors
	dial := newBlock("dial", map[string]any{"host": host, "port": json.Number(port), "client_address": "127.0.0.1:1"})
	info(dial)
	fmt.Fprintf(&log, "through the dial tunnel: %s\n", streamTalk(open(dial, ConnRef()), "ping"))
	info(dial)
	newBlock("dial", map[string]any{"port": 1})
	newBlock("dial", map[string]any{"host": "localhost"})
	newBlock("dial", map[string]any{"host": "localhost", "port": 0})
	newBlock("dial", map[string]any{"path": "rel/x"})
	newBlock("dial", map[string]any{"host": "h", "port": 1, "path": "/x"})
	newBlock("dial", map[string]any{"host": "h", "port": 70000})
	newBlock("dial", map[string]any{"host": "h", "port": 1, "bogus": 1})
	// a listen tunnel on loopback, a connection to it, which its owner
	// opens, and one to it once it has no owner
	listen := newBlock("listen", map[string]any{"port": 0, "client_target": "web:80"})
	addr := info(listen)["address"].(string)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ev := <-requested
	ref := ev["ref"].(string)
	fmt.Fprintf(&log, "requested: ref %t, peer %t, client %t\n", strings.HasPrefix(ref, "conn:") && len(ref) == 31, ev["peer"] == conn.LocalAddr().String(), ev["client"] == c.ID)
	ws := open(listen, ref)
	said := make(chan string)
	go func() { said <- talk(conn, "hello") }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_, heard, _ := ws.Read(ctx)
	_, end, _ := ws.Read(ctx)
	cancel()
	fmt.Fprintf(&log, "the owner heard %q then %q, and the connection: %s\n", heard, end, streamTalk(ws, "world"))
	fmt.Fprintf(&log, "the connection heard %s\n", <-said)
	must(t, c, "session.disown_block", map[string]any{"session_id": sid.ID, "block_ids": []string{listen}}, nil)
	info(listen)
	// The tunnel resets the connection at once: the dial may hear it first.
	conn, err = net.Dial("tcp", addr)
	noOwner := fmt.Sprint(err)
	if err == nil {
		noOwner = talk(conn, "x")
	}
	fmt.Fprintf(&log, "with no owner: reset %t\n", strings.HasSuffix(noOwner, "connection reset by peer"))
	newBlock("listen", map[string]any{"address": "nope"})
	newBlock("listen", map[string]any{"path": "rel"})
	// a listen tunnel on a Unix socket, and its close
	sock := newBlock("listen", map[string]any{"path": filepath.Join(dir, "s", "t.sock")})
	info(sock)
	st, err := os.Lstat(filepath.Join(dir, "s", "t.sock"))
	fmt.Fprintf(&log, "socket: %v %v\n", fileMode(st), err)
	// the session's SSH agent tunnel, where the server picks, and the
	// options and the second one it refuses
	newBlock("listen", map[string]any{"ssh_agent": true, "port": 5})
	newBlock("listen", map[string]any{"ssh_agent": true, "path": filepath.Join(dir, "a.sock")})
	agent := newBlock("listen", map[string]any{"ssh_agent": true, "client_target": "/agent"})
	agentSocket, _ := info(agent)["address"].(string)
	agents := filepath.Dir(agentSocket)
	newBlock("listen", map[string]any{"ssh_agent": true})
	for _, b := range slices.DeleteFunc([]string{dial, listen, sock, agent}, func(b string) bool { return b == "" }) {
		must(t, c, "block.close", map[string]any{"session_id": sid.ID, "block_id": b}, nil)
	}
	_, err = os.Stat(filepath.Join(dir, "s", "t.sock"))
	_, derr := net.Dial("tcp", addr)
	_, aerr := os.Stat(filepath.Join(agents, "f-"+sid.ID[len(sid.ID)-12:]))
	fmt.Fprintf(&log, "after close: socket gone %t, port closed %t, agent's socket gone %t\n", errors.Is(err, os.ErrNotExist), derr != nil, errors.Is(aerr, os.ErrNotExist))

	out := log.String()
	out = replacePath(out, agents+string(filepath.Separator), "<agents>"+string(filepath.Separator))
	for id, name := range map[string]string{dial: "<dial>", listen: "<listen>", sock: "<socket>", agent: "<agent>", c.ID: "<client>", target: "<target>", sid.ID[len(sid.ID)-12:]: "<session>"} {
		// A block the server refused has no ID to replace.
		if id != "" {
			out = strings.ReplaceAll(out, id, name)
		}
	}
	out = regexp.MustCompile(`127\.0\.0\.1:\d+`).ReplaceAllString(out, "127.0.0.1:<port>")
	real, _ := filepath.EvalSymlinks(dir)
	return replacePath(replacePath(out, real, "<dir>"), dir, "<dir>")
}

// replacePath replaces path in out with name, as it is and as JSON
// writes it, which on Windows doubles its backslashes.
func replacePath(out, path, name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(out, strings.Trim(jsonString(path), `"`), strings.Trim(jsonString(name), `"`)), path, name)
}

// TestTunnels checks the tunnel creator against Rex's (story 114): dial
// and listen tunnels on loopback and a Unix socket, info, a connection
// relayed through each with each direction ended apart, a listen
// tunnel's connection_requested, its connections closed while it has no
// owner, and the options Rex refuses.
func TestTunnels(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server, and a loopback server that answers what it was sent
	testHome(t)
	target := answerAll(t)
	theirs, err := dialSocket(socketIn(startRex(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	ours, _ := serve(t, testDir(t))
	defer ours.Shutdown()

	// when
	// ... the same tunnels run through each
	rex := tunnelTranscript(t, theirs, testDir(t), target)
	gorex := tunnelTranscript(t, ours, testDir(t), target)

	// then
	// ... each server answers and relays the same
	if rex != gorex {
		t.Errorf("Rex:\n%s\nGoRex:\n%s", rex, gorex)
	}
}

// fileMode is a file's mode, or none when there is no file.
func fileMode(fi os.FileInfo) os.FileMode {
	if fi == nil {
		return 0
	}
	return fi.Mode()
}
