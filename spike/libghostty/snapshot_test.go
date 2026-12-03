// Spike: does libghostty-vt, at the version Rex uses, build and run for GoRex
// on every platform GoRex ships? Throwaway: delete with its branch.
package spike

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"go.mitchellh.com/libghostty"
)

func screen(t *testing.T, term *libghostty.Terminal) string {
	t.Helper()
	f, err := libghostty.NewFormatter(term, libghostty.WithFormatterFormat(libghostty.FormatterFormatPlain), libghostty.WithFormatterTrim(true))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s, err := f.FormatString()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A server-side terminal is snapshotted, decoded as a client would, and the
// client gets the same screen and title back.
func TestSnapshotRoundTrip(t *testing.T) {
	src, err := libghostty.NewTerminal(libghostty.WithSize(80, 24), libghostty.WithMaxScrollbackLines(1000))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	src.VTWrite([]byte("\x1b]2;spike\x07\x1b[1;31mRED\x1b[0m plain\r\nsecond line\r\n"))

	snap, err := src.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(snap, []byte("GHOSTSNP")) {
		t.Fatalf("snapshot starts %q, want GHOSTSNP", snap[:8])
	}

	dec, err := libghostty.NewSnapshotDecoderBytes(snap)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	got, err := dec.Decode()
	if err != nil {
		t.Fatal(err)
	}
	defer got.Close()

	if s := screen(t, got); !strings.Contains(s, "RED plain\nsecond line") {
		t.Fatalf("restored screen %q", s)
	}
	if title, _ := got.Title(); title != "spike" {
		t.Fatalf("restored title %q", title)
	}
}

// Rex's own server's snapshot decodes. REX_SNAPSHOT names a file holding the
// start of a captured rex.data.terminal.v1 stream; it is never committed.
func TestDecodesRexSnapshot(t *testing.T) {
	path := os.Getenv("REX_SNAPSHOT")
	if path == "" {
		t.Skip("REX_SNAPSHOT not set")
	}
	stream, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	snap := stream[:bytes.Index(stream, []byte("\x1b_rex1;"))]
	dec, err := libghostty.NewSnapshotDecoderBytes(snap)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	got, err := dec.Decode()
	if err != nil {
		t.Fatal(err)
	}
	defer got.Close()
	if s := screen(t, got); !strings.Contains(s, "RED plain") {
		t.Fatalf("Rex's snapshot decoded to %q", s)
	}
}
