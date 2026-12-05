package vt

import (
	"bytes"
	"image"
	"image/draw"
	"image/png"
	"unsafe"
)

// ImageBytes is how many bytes of images of the Kitty graphics protocol a
// terminal keeps for each screen, as Ghostty's own default.
const ImageBytes = 320 << 20

// Symbols of the Kitty graphics protocol's images.
var (
	fnKittyGraphicsGet, fnKittyGraphicsImage, fnKittyImageGet, fnKittyIteratorNew, fnKittyIteratorFree,
	fnKittyPlacementNext, fnKittyPlacementGet, fnKittyRenderInfo, fnSysSet, fnAlloc uintptr

	cbDecodePNG uintptr
)

func init() {
	symbols = append(symbols, []struct {
		name string
		addr *uintptr
	}{
		{"ghostty_kitty_graphics_get", &fnKittyGraphicsGet},
		{"ghostty_kitty_graphics_image", &fnKittyGraphicsImage},
		{"ghostty_kitty_graphics_image_get", &fnKittyImageGet},
		{"ghostty_kitty_graphics_placement_iterator_new", &fnKittyIteratorNew},
		{"ghostty_kitty_graphics_placement_iterator_free", &fnKittyIteratorFree},
		{"ghostty_kitty_graphics_placement_next", &fnKittyPlacementNext},
		{"ghostty_kitty_graphics_placement_get", &fnKittyPlacementGet},
		{"ghostty_kitty_graphics_placement_render_info", &fnKittyRenderInfo},
		{"ghostty_sys_set", &fnSysSet},
		{"ghostty_alloc", &fnAlloc},
	}...)
	enums = append(enums, []struct {
		typ, name string
		value     int64
	}{
		{"GhosttyTerminalData", "KITTY_GRAPHICS", dataKittyGraphics},
		{"GhosttyKittyGraphicsData", "PLACEMENT_ITERATOR", kittyDataPlacementIterator},
		{"GhosttyKittyGraphicsPlacementData", "IMAGE_ID", placementImageID},
		{"GhosttyKittyGraphicsPlacementData", "PLACEMENT_ID", placementID},
		{"GhosttyKittyGraphicsPlacementData", "IS_VIRTUAL", placementVirtual},
		{"GhosttyKittyGraphicsPlacementData", "COLUMNS", placementColumns},
		{"GhosttyKittyGraphicsPlacementData", "ROWS", placementRows},
		{"GhosttyKittyGraphicsPlacementData", "X_OFFSET", placementXOffset},
		{"GhosttyKittyGraphicsPlacementData", "Y_OFFSET", placementYOffset},
		{"GhosttyKittyGraphicsPlacementData", "Z", placementZ},
		{"GhosttyKittyGraphicsImageData", "WIDTH", imageWidth},
		{"GhosttyKittyGraphicsImageData", "HEIGHT", imageHeight},
		{"GhosttyKittyGraphicsImageData", "FORMAT", imageFormat},
		{"GhosttyKittyGraphicsImageData", "DATA_PTR", imageDataPtr},
		{"GhosttyKittyGraphicsImageData", "DATA_LEN", imageDataLen},
		{"GhosttyKittyGraphicsImageData", "GENERATION", imageGeneration},
		{"GhosttyKittyImageFormat", "RGB", formatRGB},
		{"GhosttyKittyImageFormat", "RGBA", formatRGBA},
		{"GhosttyKittyImageFormat", "GRAY_ALPHA", formatGrayAlpha},
		{"GhosttyKittyImageFormat", "GRAY", formatGray},
		{"GhosttySysOption", "DECODE_PNG", sysOptDecodePNG},
	}...)
}

const (
	dataKittyGraphics          = 30
	kittyDataPlacementIterator = 1
	placementImageID           = 1
	placementID                = 2
	placementVirtual           = 3
	placementColumns           = 10
	placementRows              = 11
	placementXOffset           = 4
	placementYOffset           = 5
	placementZ                 = 12
	imageWidth                 = 3
	imageHeight                = 4
	imageFormat                = 5
	imageDataPtr               = 7
	imageDataLen               = 8
	imageGeneration            = 9
	formatRGB                  = 0
	formatRGBA                 = 1
	formatGrayAlpha            = 3
	formatGray                 = 4
	sysOptDecodePNG            = 1
)

// kittyRenderInfo is GhosttyKittyGraphicsPlacementRenderInfo.
type kittyRenderInfo struct {
	size                                         uintptr
	pixelWidth, pixelHeight, gridCols, gridRows  uint32
	viewportCol, viewportRow                     int32
	viewportVisible                              bool
	sourceX, sourceY, sourceWidth, sourceHeight uint32
}

// sysImage is GhosttySysImage.
type sysImage struct {
	width, height uint32
	data          uintptr
	dataLen       uint64
}

func kittyLayouts() map[string]layout {
	var ri kittyRenderInfo
	var si sysImage
	return map[string]layout{
		"GhosttyKittyGraphicsPlacementRenderInfo": {unsafe.Sizeof(ri), map[string]uintptr{
			"size": 0, "pixel_width": unsafe.Offsetof(ri.pixelWidth), "pixel_height": unsafe.Offsetof(ri.pixelHeight),
			"grid_cols": unsafe.Offsetof(ri.gridCols), "grid_rows": unsafe.Offsetof(ri.gridRows),
			"viewport_col": unsafe.Offsetof(ri.viewportCol), "viewport_row": unsafe.Offsetof(ri.viewportRow),
			"viewport_visible": unsafe.Offsetof(ri.viewportVisible), "source_x": unsafe.Offsetof(ri.sourceX),
			"source_y": unsafe.Offsetof(ri.sourceY), "source_width": unsafe.Offsetof(ri.sourceWidth),
			"source_height": unsafe.Offsetof(ri.sourceHeight),
		}},
		"GhosttySysImage": {unsafe.Sizeof(si), map[string]uintptr{
			"width": 0, "height": unsafe.Offsetof(si.height), "data": unsafe.Offsetof(si.data), "data_len": unsafe.Offsetof(si.dataLen),
		}},
	}
}

// setDecodePNG lets the library decode the PNGs programs send, which it
// cannot itself.
func setDecodePNG() error {
	cbDecodePNG = newCallback(func(_, alloc, data, n, out uintptr) uintptr {
		img, err := decodePNG(unsafe.Slice((*byte)(mem(data)), n))
		if err != nil {
			return 0
		}
		p := call(fnAlloc, alloc, uintptr(len(img.Pix)))
		if p == 0 {
			return 0
		}
		copy(unsafe.Slice((*byte)(mem(p)), len(img.Pix)), img.Pix)
		*(*sysImage)(mem(out)) = sysImage{uint32(img.Rect.Dx()), uint32(img.Rect.Dy()), p, uint64(len(img.Pix))}
		return 1
	})
	return result(call(fnSysSet, sysOptDecodePNG, cbDecodePNG))
}

// decodePNG decodes a PNG into tightly packed RGBA, refusing one larger
// than a screen's images may be.
func decodePNG(data []byte) (*image.NRGBA, error) {
	c, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if uint64(c.Width)*uint64(c.Height)*4 > ImageBytes {
		return nil, Exceeded
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if n, ok := img.(*image.NRGBA); ok && n.Rect.Min == (image.Point{}) && n.Stride == 4*n.Rect.Dx() {
		return n, nil
	}
	n := image.NewNRGBA(image.Rect(0, 0, c.Width, c.Height))
	draw.Draw(n, n.Rect, img, img.Bounds().Min, draw.Src)
	return n, nil
}

// Placement is where an image shows in the viewport.
type Placement struct {
	// Image is the image's ID, and Generation changes whenever its
	// pixels do.
	Image      uint32
	Generation uint64
	// Z orders it with the text: below the cells' backgrounds under
	// math.MinInt32/2, below the text under 0, above it from 0.
	Z int32
	// Col and Row are its first cell in the viewport; Row is negative
	// when it starts above it.
	Col, Row int
	// X and Y are the pixels it starts at in that cell, and Width and
	// Height how many pixels it covers.
	X, Y, Width, Height int
	// Source is the part of the image it shows.
	Source image.Rectangle
	// Virtual is a placement by Unicode placeholder, which shows in the
	// cells that name its image and Placement; Columns and Rows are the
	// cells it was given, 0 for as many as the image's size takes. Its
	// Width and Height are the image's, and Col, Row, X and Y are 0.
	Virtual       bool
	Placement     uint32
	Columns, Rows int
}

// Placements appends the images that show in the viewport to out, and
// the placements by Unicode placeholder, which the library gives no
// position: their cells do.
func (t *Terminal) Placements(out []Placement) []Placement {
	var g uintptr
	if t.get(dataKittyGraphics, unsafe.Pointer(&g)) != nil || g == 0 {
		return out
	}
	var it uintptr
	if !ok(call(fnKittyIteratorNew, 0, uintptr(unsafe.Pointer(&it)))) {
		return out
	}
	defer call(fnKittyIteratorFree, it)
	if !ok(call(fnKittyGraphicsGet, g, kittyDataPlacementIterator, uintptr(unsafe.Pointer(&it)))) {
		return out
	}
	for cbool(call(fnKittyPlacementNext, it)) {
		var id, x, y uint32
		var z int32
		call(fnKittyPlacementGet, it, placementImageID, uintptr(unsafe.Pointer(&id)))
		call(fnKittyPlacementGet, it, placementXOffset, uintptr(unsafe.Pointer(&x)))
		call(fnKittyPlacementGet, it, placementYOffset, uintptr(unsafe.Pointer(&y)))
		call(fnKittyPlacementGet, it, placementZ, uintptr(unsafe.Pointer(&z)))
		img := call(fnKittyGraphicsImage, g, uintptr(id))
		var virtual bool
		call(fnKittyPlacementGet, it, placementVirtual, uintptr(unsafe.Pointer(&virtual)))
		if virtual && img != 0 {
			var pid, cols, rows, w, h uint32
			var gen uint64
			call(fnKittyPlacementGet, it, placementID, uintptr(unsafe.Pointer(&pid)))
			call(fnKittyPlacementGet, it, placementColumns, uintptr(unsafe.Pointer(&cols)))
			call(fnKittyPlacementGet, it, placementRows, uintptr(unsafe.Pointer(&rows)))
			call(fnKittyImageGet, img, imageWidth, uintptr(unsafe.Pointer(&w)))
			call(fnKittyImageGet, img, imageHeight, uintptr(unsafe.Pointer(&h)))
			call(fnKittyImageGet, img, imageGeneration, uintptr(unsafe.Pointer(&gen)))
			out = append(out, Placement{Image: id, Generation: gen, Z: z, Width: int(w), Height: int(h),
				Source: image.Rect(0, 0, int(w), int(h)), Virtual: true, Placement: pid, Columns: int(cols), Rows: int(rows)})
			continue
		}
		info := kittyRenderInfo{size: unsafe.Sizeof(kittyRenderInfo{})}
		if img == 0 || !ok(call(fnKittyRenderInfo, it, img, t.h, uintptr(unsafe.Pointer(&info)))) || !info.viewportVisible {
			continue
		}
		var gen uint64
		call(fnKittyImageGet, img, imageGeneration, uintptr(unsafe.Pointer(&gen)))
		out = append(out, Placement{
			Image: id, Generation: gen, Z: z, Col: int(info.viewportCol), Row: int(info.viewportRow),
			X: int(x), Y: int(y), Width: int(info.pixelWidth), Height: int(info.pixelHeight),
			Source: image.Rect(int(info.sourceX), int(info.sourceY), int(info.sourceX+info.sourceWidth), int(info.sourceY+info.sourceHeight)),
		})
	}
	return out
}

// Image returns a copy of the pixels of the image of ID id, or nil.
func (t *Terminal) Image(id uint32) *image.NRGBA {
	var g uintptr
	if t.get(dataKittyGraphics, unsafe.Pointer(&g)) != nil || g == 0 {
		return nil
	}
	img := call(fnKittyGraphicsImage, g, uintptr(id))
	if img == 0 {
		return nil
	}
	var w, h uint32
	var format int32
	var data, n uintptr
	for _, f := range []struct {
		key int
		out unsafe.Pointer
	}{{imageWidth, unsafe.Pointer(&w)}, {imageHeight, unsafe.Pointer(&h)}, {imageFormat, unsafe.Pointer(&format)},
		{imageDataPtr, unsafe.Pointer(&data)}, {imageDataLen, unsafe.Pointer(&n)}} {
		if !ok(call(fnKittyImageGet, img, uintptr(f.key), uintptr(f.out))) {
			return nil
		}
	}
	src := unsafe.Slice((*byte)(mem(data)), n)
	px := int(w) * int(h)
	bpp := map[int32]int{formatRGB: 3, formatRGBA: 4, formatGrayAlpha: 2, formatGray: 1}[format]
	if bpp == 0 || len(src) < px*bpp {
		return nil
	}
	out := image.NewNRGBA(image.Rect(0, 0, int(w), int(h)))
	for i := range px {
		s, d := src[i*bpp:], out.Pix[i*4:]
		switch format {
		case formatRGB:
			d[0], d[1], d[2], d[3] = s[0], s[1], s[2], 255
		case formatRGBA:
			copy(d[:4], s[:4])
		case formatGrayAlpha:
			d[0], d[1], d[2], d[3] = s[0], s[0], s[0], s[1]
		case formatGray:
			d[0], d[1], d[2], d[3] = s[0], s[0], s[0], 255
		}
	}
	return out
}
