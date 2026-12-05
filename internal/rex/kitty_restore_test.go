//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.mitchellh.com/libghostty"
)

// placementsOf lists the image, first cell, cells and pixels covered of
// each placement that shows in a terminal, and the image's pixels.
func placementsOf(t *testing.T, term *libghostty.Terminal) []string {
	t.Helper()
	kg, err := term.KittyGraphics()
	if err != nil {
		t.Fatal(err)
	}
	it, err := libghostty.NewKittyGraphicsPlacementIterator()
	if err != nil {
		t.Fatal(err)
	}
	defer it.Close()
	if err := kg.PlacementIterator(it); err != nil {
		t.Fatal(err)
	}
	var out []string
	for it.Next() {
		id, _ := it.ImageID()
		img := kg.Image(id)
		if v, _ := it.IsVirtual(); v {
			c, _ := it.Columns()
			r, _ := it.Rows()
			out = append(out, fmt.Sprintf("%d by placeholder over %dx%d cells", id, c, r))
			continue
		}
		r, err := it.RenderInfo(img, term)
		if err != nil {
			t.Fatal(err)
		}
		px, _ := img.Pixels()
		out = append(out, fmt.Sprintf("%d at %d,%d over %dx%d cells, %dx%d px: %x", id, r.ViewportCol, r.ViewportRow, r.GridCols, r.GridRows, r.PixelWidth, r.PixelHeight, px))
	}
	slices.Sort(out)
	return out
}

// TestRestoreImages checks that a client restoring a terminal from its
// snapshot, as on a reconnect, shows its images where they were, over
// the cells they were given or at their own size in its own cells.
func TestRestoreImages(t *testing.T) {
	// given
	// ... a server's terminal with text and a PNG placed over 2×1 cells
	// on its second row, then a raw 30×1 image on its third, over 3 cells,
	// and the PNG placed by placeholder over 4×2 cells
	server, err := newVT(10, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.Resize(10, 5, 10, 20); err != nil {
		t.Fatal(err)
	}
	server.VTWrite([]byte("top\r\n ab\x1b_Ga=T,f=100,i=7,c=2,r=1,q=2;" + kittyPNG + "\x1b\\\r\n\x1b_Ga=T,f=24,s=30,v=1,i=8,q=2;AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/\x1b\\x\x1b_Ga=p,U=1,i=7,p=3,c=4,r=2,q=2\x1b\\"))
	snap, err := server.Snapshot()
	if err != nil {
		t.Fatal(err)
	}

	// when
	// ... a client's terminal of narrower cells is drawn from the
	// snapshot
	_, screen, _, err := restoreScreen(bytes.NewReader(snap))
	if err != nil {
		t.Fatal(err)
	}
	client, err := newVT(10, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Resize(10, 5, 7, 20); err != nil {
		t.Fatal(err)
	}
	client.VTWrite(screen)

	// then
	// ... it shows the PNG over its 2×1 cells and by placeholder, the raw
	// image at its 30 pixels, and its cursor where the server's is
	red, blue := "ff0000ff", strings.Repeat("0000ff", 30)
	want := []string{"7 at 3,1 over 2x1 cells, 14x20 px: " + red, "7 by placeholder over 4x2 cells", "8 at 0,2 over 5x1 cells, 30x1 px: " + blue}
	if got := placementsOf(t, client); !slices.Equal(got, want) {
		t.Errorf("the client shows %q, want %q", got, want)
	}
	x, _ := client.CursorX()
	y, _ := client.CursorY()
	wx, _ := server.CursorX()
	wy, _ := server.CursorY()
	if x != wx || y != wy {
		t.Errorf("the client's cursor is at %d,%d, want %d,%d", x, y, wx, wy)
	}
}
