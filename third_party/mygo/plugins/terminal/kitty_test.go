package terminal

import (
	"image"
	imgcolor "image/color"
	"slices"
	"testing"

	"github.com/egoist/mygo/plugins/terminal/internal/vt"
)

// redPNG is a 1×1 red PNG, base64.
const redPNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC"

// kittyTerminal is a 10×5 terminal of 10×20-pixel cells that has been
// written p.
func kittyTerminal(t *testing.T, p string) *vt.Terminal {
	t.Helper()
	if err := Load(); err != nil {
		t.Fatal(err)
	}
	term, err := vt.NewTerminal(10, 5, vt.Effects{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(term.Free)
	if err := term.Resize(10, 5, 10, 20); err != nil {
		t.Fatal(err)
	}
	term.Write([]byte(p))
	return term
}

// TestKittyImagePlaced checks that a PNG a program sends with the Kitty
// graphics protocol is placed where the cursor was, scrolls with the
// text and keeps its pixels.
func TestKittyImagePlaced(t *testing.T) {
	// given
	// ... a PNG placed over 2×1 cells on the second row, below the text,
	// then a line more than the screen holds
	term := kittyTerminal(t, "\r\n ab\x1b_Ga=T,f=100,i=7,c=2,r=1,z=-1,q=2;"+redPNG+"\x1b\\\r\n\r\n\r\n\r\n")

	// when
	// ... its placements are read
	got := term.Placements(nil)

	// then
	// ... it shows one row higher, from the cursor's column, over its
	// cells' pixels, with its one red pixel
	if len(got) != 1 {
		t.Fatalf("placements %+v, want one", got)
	}
	want := vt.Placement{Image: 7, Generation: got[0].Generation, Z: -1, Col: 3, Row: 0, Width: 20, Height: 20, Source: image.Rect(0, 0, 1, 1)}
	if got[0] != want {
		t.Errorf("placement %+v, want %+v", got[0], want)
	}
	if c := term.Image(7).NRGBAAt(0, 0); c != (imgcolor.NRGBA{255, 0, 0, 255}) {
		t.Errorf("its pixel is %v, want red", c)
	}
}

// TestKittyImageDeleted checks that an image a program deletes no
// longer shows.
func TestKittyImageDeleted(t *testing.T) {
	// given
	// ... a placed PNG
	term := kittyTerminal(t, "\x1b_Ga=T,f=100,i=7,q=2;"+redPNG+"\x1b\\")

	// when
	// ... the program deletes it
	term.Write([]byte("\x1b_Ga=d,d=I,i=7\x1b\\"))

	// then
	// ... nothing shows
	if got := term.Placements(nil); len(got) != 0 {
		t.Errorf("placements %+v after the delete", got)
	}
}

// TestKittyVirtualPlacement checks that a placement by Unicode
// placeholder is listed as virtual, with the cells it was given.
func TestKittyVirtualPlacement(t *testing.T) {
	// given
	// ... a PNG sent, then placed virtually over 4×2 cells
	term := kittyTerminal(t, "\x1b_Ga=t,f=100,i=9,q=2;"+redPNG+"\x1b\\\x1b_Ga=p,U=1,i=9,p=3,c=4,r=2,q=2\x1b\\")

	// when
	// ... its placements are read
	got := term.Placements(nil)

	// then
	// ... the one is virtual, of its placement and cells, at the image's size
	if len(got) != 1 {
		t.Fatalf("placements %+v, want one", got)
	}
	want := vt.Placement{Image: 9, Generation: got[0].Generation, Width: 1, Height: 1, Source: image.Rect(0, 0, 1, 1), Virtual: true, Placement: 3, Columns: 4, Rows: 2}
	if got[0] != want {
		t.Errorf("placement %+v, want %+v", got[0], want)
	}
}

// TestPlaceholderRuns checks that placeholder cells join into runs as
// Kitty's: a cell without a column continues the cell before it, and one
// of another image, placement or column starts a run.
func TestPlaceholderRuns(t *testing.T) {
	// given
	// ... cells of image 1 at row 2 from column 0, the next two without
	// diacritics, then one of placement 5, then one at column 9
	cells := []placeholder{
		{x: 0, image: 1, row: 2, col: 0, high: -1}, {x: 1, image: 1, row: -1, col: -1, high: -1}, {x: 2, image: 1, row: 2, col: -1, high: -1},
		{x: 3, image: 1, id: 5, row: -1, col: -1, high: -1}, {x: 4, image: 1, id: 5, row: 2, col: 9, high: -1},
	}

	// when
	// ... they are joined
	got := placeholderRuns(cells)

	// then
	// ... the first three are one run from column 0, and the other two
	// runs of their own, the first from row and column 0
	want := []placeholderRun{
		{x: 0, width: 3, image: 1, row: 2, col: 0, high: -1},
		{x: 3, width: 1, image: 1, id: 5, row: 0, col: 0, high: -1},
		{x: 4, width: 1, image: 1, id: 5, row: 2, col: 9, high: -1},
	}
	if !slices.Equal(got, want) {
		t.Errorf("runs %+v, want %+v", got, want)
	}
}
