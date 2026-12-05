//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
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
// escape sequence it was in the middle of, drawn for a screen of its
// size, which size gives.
func restoreScreen(r io.Reader) (n uint, screen []byte, size [2]int, err error) {
	d, err := libghostty.NewSnapshotDecoder(r)
	if err != nil {
		return 0, nil, size, err
	}
	defer d.Close()
	if err := d.SetMaxContinuationBytes(maxContinuation); err != nil {
		return 0, nil, size, err
	}
	if err := d.SetRetainContinuation(true); err != nil {
		return 0, nil, size, err
	}
	if err := d.SetKittyImageStorageLimit(kittyImageBytes); err != nil {
		return 0, nil, size, err
	}
	t, err := d.Decode()
	if err != nil {
		return 0, nil, size, fmt.Errorf("rex: a terminal stream's snapshot: %w", err)
	}
	defer t.Close()
	cols, _ := t.Cols()
	rows, _ := t.Rows()
	size = [2]int{int(cols), int(rows)}
	if n, err = d.SourceOffset(); err != nil {
		return 0, nil, size, err
	}
	cont, err := t.Continuation()
	if err != nil {
		return 0, nil, size, err
	}
	var out []byte
	if title, _ := t.Title(); title != "" {
		out = fmt.Appendf(out, "\x1b]2;%s\x07", title)
	}
	var alt []byte
	if screen, _ := t.ActiveScreen(); screen == libghostty.ScreenAlternate {
		// Its format switches to it; the primary screen goes first. CAN
		// ends the escape sequence the terminal may be in.
		alt = append(formatVT(t), formatImages(t)...)
		t.VTWrite([]byte("\x18\x1b[?1049l"))
	}
	out = append(out, markPrompts(t, formatVT(t))...)
	out = append(out, formatImages(t)...)
	out = append(out, alt...)
	return n, append(out, cont...), size, nil
}

// markPrompts puts back into vt, formatVT's output of the terminal's
// primary screen, the rows OSC 133 marks as a shell's prompt, which the
// formatter leaves out. The formatter writes each row of the screen, the
// scrollback first, on a line of its own, so a row's mark goes at its
// line's start, where OSC 133;A starts no fresh line (the other terminal
// is new, its cursor at the start too). A prompt goes on over the rows
// after it until one not marked, which OSC 133;C ends it at.
func markPrompts(t *libghostty.Terminal, vt []byte) []byte {
	out := make([]byte, 0, len(vt))
	prompt := false
	for y, line := range bytes.Split(vt, []byte("\r\n")) {
		if y > 0 {
			out = append(out, "\r\n"...)
		}
		sem := libghostty.RowSemanticNone
		if g, err := t.GridRef(libghostty.Point{Tag: libghostty.PointTagScreen, Y: uint32(y)}); err == nil {
			if row, err := g.Row(); err == nil {
				sem, _ = row.Semantic()
			}
		}
		switch {
		case sem == libghostty.RowSemanticPromptPrimary:
			out = append(out, "\x1b]133;A\x07"...)
		case sem == libghostty.RowSemanticPromptContinuation && !prompt:
			out = append(out, "\x1b]133;A;k=c\x07"...)
		case sem == libghostty.RowSemanticNone && prompt:
			out = append(out, "\x1b]133;C\x07"...)
		}
		prompt = sem != libghostty.RowSemanticNone
		out = append(out, line...)
	}
	return out
}

// formatImages returns Kitty graphics commands that show the images of
// the terminal's active screen where they show, in a terminal its
// formatVT drew: each image once, then each placement at its cell, as
// the program gave it (the cells a size in cells takes are the other
// terminal's), the cursor put back after.
// shortcut: placements starting above the screen or in the scrollback, and images not placed, are left out; send them as the snapshot holds them if reconnecting loses one a program needs.
func formatImages(t *libghostty.Terminal) []byte {
	kg, err := t.KittyGraphics()
	if err != nil {
		return nil
	}
	it, err := libghostty.NewKittyGraphicsPlacementIterator()
	if err != nil {
		return nil
	}
	defer it.Close()
	if kg.PlacementIterator(it) != nil {
		return nil
	}
	var out []byte
	sent := map[uint32]bool{}
	for it.Next() {
		p, err := it.Info()
		if err != nil {
			continue
		}
		img := kg.Image(p.ImageID)
		r, err := it.RenderInfo(img, t)
		if !p.IsVirtual && (err != nil || !r.ViewportVisible || r.ViewportRow < 0) {
			continue
		}
		if !sent[p.ImageID] {
			info, err := img.Info()
			f := map[libghostty.KittyImageFormat]string{libghostty.KittyImageFormatRGB: "24", libghostty.KittyImageFormatRGBA: "32"}[info.Format]
			if err != nil || info.PixelsPending || f == "" {
				continue
			}
			sent[p.ImageID] = true
			out = append(out, kittyDirect([][2]string{{"a", "t"}, {"f", f}, {"s", fmt.Sprint(info.Width)},
				{"v", fmt.Sprint(info.Height)}, {"i", fmt.Sprint(p.ImageID)}, {"q", "2"}}, info.Pixels)...)
		}
		if p.IsVirtual {
			// It shows in its placeholder cells, which formatVT drew.
			out = fmt.Appendf(out, "\x1b_Ga=p,U=1,i=%d,p=%d,c=%d,r=%d,z=%d,q=2\x1b\\", p.ImageID, p.PlacementID, p.Columns, p.Rows, p.Z)
			continue
		}
		out = fmt.Appendf(out, "\x1b[%d;%dH\x1b_Ga=p,i=%d,p=%d,x=%d,y=%d,w=%d,h=%d,X=%d,Y=%d,c=%d,r=%d,z=%d,C=1,q=2\x1b\\",
			r.ViewportRow+1, r.ViewportCol+1, p.ImageID, p.PlacementID, p.SourceX, p.SourceY, p.SourceWidth, p.SourceHeight,
			p.XOffset, p.YOffset, p.Columns, p.Rows, p.Z)
	}
	if len(out) == 0 {
		return nil
	}
	x, _ := t.CursorX()
	y, _ := t.CursorY()
	return fmt.Appendf(out, "\x1b[%d;%dH", y+1, x+1)
}
