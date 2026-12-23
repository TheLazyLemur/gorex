package blockplugin

import "encoding/binary"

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
	frameInput  = 0x01 // payload: bytes the user typed
	frameResize = 0x02 // payload: columns, rows, cell width, cell height, each a big-endian uint32
)

func appendFrame(b []byte, kind byte, payload []byte) []byte {
	b = append(b, kind)
	b = binary.BigEndian.AppendUint32(b, uint32(len(payload)))
	return append(b, payload...)
}

// AppendTerminalInput appends a frame that types p into a terminal UI.
func AppendTerminalInput(b, p []byte) []byte { return appendFrame(b, frameInput, p) }

// AppendTerminalResize appends a frame that resizes a terminal UI.
func AppendTerminalResize(b []byte, s TerminalSize) []byte {
	var p []byte
	for _, v := range []int{s.Columns, s.Rows, s.CellWidth, s.CellHeight} {
		p = binary.BigEndian.AppendUint32(p, uint32(v))
	}
	return appendFrame(b, frameResize, p)
}
