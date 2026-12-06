//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/coder/websocket"
)

// A scenario's stream steps read a block's stream as a client gets it:
// stream.open opens the connection's stream of block_id, past its
// snapshot, and stream.read reads on. Each reads until a message of
// Rex's whose type is until, or output that holds until, and gives the
// messages, without their nonce, and the output read, and the status
// and reason the stream closed with when it closes first.
type streams map[string]*openStream

type openStream struct {
	ws    *websocket.Conn
	r     *wsReader
	nonce uint64
	rest  []byte
}

func (ss streams) close() {
	for _, s := range ss {
		s.ws.CloseNow()
	}
}

func (ss streams) call(c *Client, method string, args map[string]any) (any, error) {
	block, _ := args["block_id"].(string)
	until, _ := args["until"].(string)
	if method == "stream.open" {
		var tk struct {
			Ticket string `json:"ticket"`
		}
		if err := c.Call("data.connect", map[string]any{"session_id": args["session_id"], "block_id": block, "data_ref_id": "terminal", "subprotocol": terminalProtocol}, &tk); err != nil {
			return nil, err
		}
		raw, _ := base64.RawURLEncoding.DecodeString(tk.Ticket)
		ws, _, nonce, err := c.dialData(append([]byte{msgHello}, raw...))
		if err != nil {
			return nil, err
		}
		s := &openStream{ws: ws, r: &wsReader{ws: ws}, nonce: nonce}
		var snap bytes.Buffer
		n, _, _, err := restoreScreen(io.TeeReader(s.r, &snap))
		if err != nil {
			return nil, err
		}
		s.rest = snap.Bytes()[n:]
		ss[c.ID+block] = s
	}
	s := ss[c.ID+block]
	if s == nil {
		return nil, fmt.Errorf("no stream of %s is open", block)
	}
	return s.read(until)
}

// read reads the stream until a message of type until, or output that
// holds until.
func (s *openStream) read(until string) (any, error) {
	messages := []any{}
	var output []byte
	start := []byte("\x1b_rex1;")
	for {
		i := bytes.Index(s.rest, start)
		end := -1
		if i >= 0 {
			end = bytes.Index(s.rest[i:], []byte("\x1b\\"))
		}
		switch {
		case i >= 0 && end >= 0:
			output = append(output, s.rest[:i]...)
			body := string(s.rest[i+len(start) : i+end])
			s.rest = s.rest[i+end+2:]
			nonce, j, _ := strings.Cut(body, ";")
			var m map[string]any
			if nonce != fmt.Sprint(s.nonce) || json.Unmarshal([]byte(j), &m) != nil {
				output = append(output, body...)
				continue
			}
			messages = append(messages, m)
			if m["type"] == until {
				return map[string]any{"messages": messages, "output": string(output)}, nil
			}
			continue
		case i < 0:
			// Keep what may start a message.
			keep := 0
			for k := 1; k < len(start) && k <= len(s.rest); k++ {
				if bytes.HasSuffix(s.rest, start[:k]) {
					keep = k
				}
			}
			output = append(output, s.rest[:len(s.rest)-keep]...)
			s.rest = s.rest[len(s.rest)-keep:]
		}
		if until != "" && strings.Contains(string(output), until) {
			return map[string]any{"messages": messages, "output": string(output)}, nil
		}
		buf := make([]byte, 64<<10)
		n, err := s.r.Read(buf)
		if ce := (websocket.CloseError{}); errors.As(err, &ce) {
			return map[string]any{"messages": messages, "output": string(output), "closed": int(ce.Code), "reason": ce.Reason}, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading the stream for %q, with %q read: %w", until, output, err)
		}
		s.rest = append(s.rest, buf[:n]...)
	}
}
