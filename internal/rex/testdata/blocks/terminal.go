package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// open is what of a message is about a terminal.
type open struct {
	Endpoint string `json:"data_endpoint"`
	StreamID uint64 `json:"stream_id"`
	Token    string `json:"token"`
	Size     struct {
		Columns int `json:"columns"`
		Rows    int `json:"rows"`
	} `json:"size"`
}

// terminalWords are what the orders may say of terminal.open: connect
// before answering, twice, with another token, or to send nothing and go;
// never read, print without end, or not say that the stream ended.
var terminalWords = []string{"first", "twice", "stranger", "gone", "deaf", "flood", "silent"}

type terminal struct {
	conn   net.Conn
	synced chan struct{}
	sent   atomic.Uint64
	last   string // what to say as the stream ends, in place of the usual
}

func (t *terminal) Write(p []byte) (int, error) {
	n, err := t.conn.Write(p)
	t.sent.Add(uint64(n))
	return n, err
}

func openTerminal(endpoint, word string, m message, log *os.File, say func(string, ...any)) *terminal {
	token, err := base64.RawURLEncoding.DecodeString(m.Token)
	if err != nil {
		panic(err)
	}
	if word == "stranger" {
		token[0]++
	}
	dial := func() net.Conn {
		c, err := net.Dial("unix", endpoint)
		if err != nil {
			panic(err)
		}
		c.Write(append([]byte{1}, token...))
		return c
	}
	reply := func() { say(`{"type":"reply","id":%d}`, m.ID) }
	if word != "first" {
		reply()
	}
	t := &terminal{conn: dial(), synced: make(chan struct{}, 1)}
	if word == "twice" {
		dial()
	}
	if word == "first" {
		time.Sleep(100 * time.Millisecond)
		reply()
	}
	if word == "gone" {
		t.conn.Close()
		return t
	}
	fmt.Fprintf(t, "%dx%d\r\n", m.Size.Columns, m.Size.Rows)
	note := func(kind string, data any) {
		b, _ := json.Marshal(map[string]any{"type": "frame", "block_id": m.BlockID, kind: data})
		log.Write(append(b, '\n'))
	}
	switch word {
	case "flood":
		go func() {
			line := []byte(strings.Repeat("flood ", 1000) + "\r\n")
			for {
				if _, err := t.Write(line); err != nil {
					note("flooded", true)
					return
				}
			}
		}()
	case "deaf":
		return t
	}
	go func() {
		for {
			var head [5]byte
			if _, err := io.ReadFull(t.conn, head[:]); err != nil {
				break
			}
			p := make([]byte, binary.BigEndian.Uint32(head[1:]))
			if _, err := io.ReadFull(t.conn, p); err != nil {
				break
			}
			switch {
			case head[0] == 1 && string(p) == synced:
				t.synced <- struct{}{}
			case head[0] == 1:
				note("input", fmt.Sprintf("%q", p))
			case head[0] == 2 && len(p) == 16:
				var size []uint32
				for i := 0; i < 16; i += 4 {
					size = append(size, binary.BigEndian.Uint32(p[i:]))
				}
				note("resize", size)
			default:
				note(fmt.Sprint("kind ", head[0]), hex.EncodeToString(p))
			}
		}
		note("end", true)
		if t.last == "" {
			t.last = `"code":7,"count":$COUNT,"message":"EOF","terminal_result":"failed"`
		}
		if word != "silent" {
			say(`{"type":"data.closed","block_id":%q,"stream_id":%d,%s}`, m.BlockID, m.StreamID, strings.ReplaceAll(t.last, "$COUNT", fmt.Sprint(t.sent.Load())))
		}
	}()
	return t
}

// print draws what a call says, and returns once the server has read it:
// the terminal answers the question that follows it, as a real one does.
func (t *terminal) print(args json.RawMessage) error {
	var a struct {
		Data string `json:"data"`
		Hex  string `json:"hex"`
		// Raw leaves out the question, and End, the members of data.closed,
		// $COUNT in them what was sent, closes the stream after it.
		Raw bool   `json:"raw"`
		End string `json:"end"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return err
	}
	if t == nil {
		return errors.New("no terminal is open")
	}
	b, err := hex.DecodeString(a.Hex)
	if err != nil {
		return err
	}
	if _, err := t.Write(append([]byte(a.Data), b...)); err != nil {
		return errors.New("the terminal is closed")
	}
	if a.End != "" {
		t.last = a.End
		return t.conn.Close()
	}
	if a.Raw {
		return nil
	}
	io.WriteString(t, "\x1b[5n")
	select {
	case <-t.synced:
		return nil
	case <-time.After(3 * time.Second):
		return errors.New("the terminal answers no question")
	}
}

// synced is the answer to that question.
const synced = "\x1b[0n"
