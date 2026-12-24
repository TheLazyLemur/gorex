package blockplugin

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// A plugin opens a data connection with dataHeaderVersion and the raw
// 16 bytes of the token the server gave it; after that, a terminal UI's
// connection carries the UI's output to the server as it is, and frames to
// the plugin.
const (
	dataHeaderVersion = 0x01
	tokenSize         = 16
)

// A frame to a terminal UI is its kind, its payload's length as a
// big-endian uint32, then the payload. Rex 1.1.0-preview.3 also has kind
// 3, watched, which preview.2 does not.
const (
	FrameInput  = 0x01 // payload: bytes the user typed
	FrameResize = 0x02 // payload: columns, rows, cell width, cell height, each a big-endian uint32
)

func appendFrame(b []byte, kind byte, payload []byte) []byte {
	b = append(b, kind)
	b = binary.BigEndian.AppendUint32(b, uint32(len(payload)))
	return append(b, payload...)
}

// AppendTerminalInput appends a frame that types p into a terminal UI.
func AppendTerminalInput(b, p []byte) []byte { return appendFrame(b, FrameInput, p) }

// AppendTerminalResize appends a frame that resizes a terminal UI.
func AppendTerminalResize(b []byte, s TerminalSize) []byte {
	var p []byte
	for _, v := range []int{s.Columns, s.Rows, s.CellWidth, s.CellHeight} {
		p = binary.BigEndian.AppendUint32(p, uint32(v))
	}
	return appendFrame(b, FrameResize, p)
}

// DialData opens a plugin's data connection for a token, as terminal.open
// gives it.
func DialData(endpoint, token string) (net.Conn, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != tokenSize {
		return nil, fmt.Errorf("the token of a data connection must be %d bytes in base64url", tokenSize)
	}
	c, err := net.DialTimeout("unix", endpoint, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if _, err := c.Write(append([]byte{dataHeaderVersion}, raw...)); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// ReadFrame reads the next frame of a terminal UI's connection.
func ReadFrame(r io.Reader) (kind byte, payload []byte, err error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(head[1:])
	if n > MaxLine {
		return 0, nil, fmt.Errorf("a frame of %d bytes is too long", n)
	}
	payload = make([]byte, n)
	_, err = io.ReadFull(r, payload)
	return head[0], payload, err
}

// ParseSize reads the payload of a FrameResize.
func ParseSize(p []byte) (s TerminalSize, ok bool) {
	if len(p) < 16 {
		return s, false
	}
	at := func(i int) int { return int(binary.BigEndian.Uint32(p[4*i:])) }
	return TerminalSize{Columns: at(0), Rows: at(1), CellWidth: at(2), CellHeight: at(3)}, true
}
