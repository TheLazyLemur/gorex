package tui

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// TestPrintLetsNoControlThrough draws text full of escapes and controls: none
// of it reaches the terminal as one.
func TestPrintLetsNoControlThrough(t *testing.T) {
	// given
	// ... text that would set the clipboard, the title and the cursor
	hostile := "a\x1b]52;c;aGk=\x07b\x1b[2Jc\u009b31md\x00\x7f\r\n\te\xff"
	s := NewScreen(40, 2, false, false)

	// when
	// ... a block prints it, links to it and has it as its title
	s.Clear().Print(1, 1, Span{Text: hostile, Style: Style{Link: "http://x/" + hostile}})
	s.SetTitle(hostile)
	s.Copy(hostile)
	out := s.Flush()

	// then
	// ... none of its controls is there, nor an escape it had
	for _, bad := range []string{"a\x1b", "b\x1b", "\u009b", "\x00", "\x07", "\x7f", "\r", "\n", "\t"} {
		if strings.Contains(out, bad) {
			t.Errorf("%q has %q", out, bad)
		}
	}
}

// TestDecoderTakesAnything feeds random bytes, in pieces of any size.
func TestDecoderTakesAnything(t *testing.T) {
	// given
	// ... bytes much like a terminal's
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	r := rand.New(rand.NewPCG(seed, 0))
	parts := []string{"\x1b", "[", "200~", "201~", "<", "0;1;1M", "1;5", "u", ";", ":", "99999999999999999999", "A", "\x00", "\xff", "\xf0\x9f", "é", "日", "O", "P", "~", "?997;1n", "I"}
	var in []byte
	for range 200_000 {
		in = append(in, parts[r.IntN(len(parts))]...)
	}

	// when
	// ... they come in pieces
	var d Decoder
	most := 0
	for len(in) > 0 {
		n := min(1+r.IntN(40), len(in))
		d.Feed(in[:n])
		in = in[n:]
		most = max(most, len(d.buf))
	}
	d.Flush()

	// then
	// ... it came to the end, and kept no more than a sequence's most
	if most > longest+100 {
		t.Errorf("it kept %d bytes", most)
	}
}

// TestScreenOfAnySize draws on screens no terminal has.
func TestScreenOfAnySize(t *testing.T) {
	for _, size := range [][2]int{{0, 0}, {-5, 3}, {1, 1}, {1 << 30, 1 << 30}} {
		// given
		// ... a screen of that size
		s := NewScreen(size[0], size[1], false, false)

		// when
		// ... wide text is printed over its edges
		f := s.Clear()
		f.Print(f.Width, f.Height, Span{Text: "日本"})
		f.Cut(-3, -3, 1<<40, 1<<40).Fill(Style{Bold: true})
		s.Flush()

		// then
		// ... it has a size that can be drawn
		if s.Width < 1 || s.Height < 1 || s.Width > maxSide || s.Height > maxSide {
			t.Errorf("a screen of %v is %d×%d", size, s.Width, s.Height)
		}
	}
}

// TestLongPasteIsDrawnAtOnce draws a prompt that a long text was pasted into,
// with the cursor at its end.
func TestLongPasteIsDrawnAtOnce(t *testing.T) {
	// given
	// ... a prompt with 300,000 characters
	var p Prompt
	p.Handle(Event{Kind: Paste, Text: strings.Repeat("a", 300_000)})
	s := NewScreen(80, 2, false, false)

	// when
	// ... it is drawn
	began := time.Now()
	p.Draw(s.Clear().Cut(0, 1, 80, 1))
	took := time.Since(began)

	// then
	// ... it shows the text's end, at once
	if out := s.Flush(); !strings.Contains(out, strings.Repeat("a", 78)) || took > 2*time.Second {
		t.Errorf("after %v it drew %q", took, out)
	}
}
