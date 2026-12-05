//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"io"

	"go.mitchellh.com/libghostty"
)

// formatVT returns the terminal's active screen, with its scrollback, as
// escape sequences that draw it in another terminal. The palette is left
// out: the other terminal keeps its own colours.
func formatVT(t *libghostty.Terminal) []byte {
	f, err := libghostty.NewFormatter(t, libghostty.WithFormatterFormat(libghostty.FormatterFormatVT),
		libghostty.WithFormatterExtras(libghostty.FormatterExtrasAll&^libghostty.FormatterExtraPalette))
	if err != nil {
		panic(err) // only bad options fail
	}
	defer f.Close()
	out, err := f.Format()
	if err != nil {
		panic(err)
	}
	return out
}

// restoreScreen decodes the snapshot a terminal stream starts with, read
// from r, and returns how many bytes it took and escape sequences
// that bring a terminal to the same state: its title, its primary
// screen, its alternate screen when that shows, and the start of an
// escape sequence it was in the middle of.
func restoreScreen(r io.Reader) (n uint, screen []byte, err error) {
	d, err := libghostty.NewSnapshotDecoder(r)
	if err != nil {
		return 0, nil, err
	}
	defer d.Close()
	if err := d.SetMaxContinuationBytes(maxContinuation); err != nil {
		return 0, nil, err
	}
	if err := d.SetRetainContinuation(true); err != nil {
		return 0, nil, err
	}
	t, err := d.Decode()
	if err != nil {
		return 0, nil, fmt.Errorf("rex: a terminal stream's snapshot: %w", err)
	}
	defer t.Close()
	if n, err = d.SourceOffset(); err != nil {
		return 0, nil, err
	}
	cont, err := t.Continuation()
	if err != nil {
		return 0, nil, err
	}
	var out []byte
	if title, _ := t.Title(); title != "" {
		out = fmt.Appendf(out, "\x1b]2;%s\x07", title)
	}
	var alt []byte
	if screen, _ := t.ActiveScreen(); screen == libghostty.ScreenAlternate {
		// Its format switches to it; the primary screen goes first. CAN
		// ends the escape sequence the terminal may be in.
		alt = formatVT(t)
		t.VTWrite([]byte("\x18\x1b[?1049l"))
	}
	out = append(out, formatVT(t)...)
	out = append(out, alt...)
	return n, append(out, cont...), nil
}
