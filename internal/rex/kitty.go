//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"go.mitchellh.com/libghostty"
)

// kittyImageBytes is how many bytes of Kitty graphics images a terminal
// keeps for each screen, the server's and the snapshot decoder's.
// shortcut: Ghostty's own default, as Rex's figure is not in its binary's text; probe Rex's eviction if a program's images go missing.
const kittyImageBytes = 320 << 20

// maxKittyCommand is the longest command naming a file, a temporary file
// or shared memory that the server holds whole to rewrite it; a longer
// one goes through as it is.
const maxKittyCommand = 64 << 10

var pngDecoder sync.Once

// setKittyGraphics lets a terminal keep the images programs send with the
// Kitty graphics protocol, as Rex's server does: PNGs too, and those in a
// file or a temporary file.
func setKittyGraphics(t *libghostty.Terminal) error {
	pngDecoder.Do(func() { libghostty.SysSetDecodePng(decodePNG) })
	limit := uint64(kittyImageBytes)
	dir := os.TempDir()
	return errors.Join(t.SetKittyImageStorageLimit(&limit), t.SetKittyImageMediumFile(true),
		t.SetKittyImageMediumTempFile(&dir))
}

// decodePNG decodes a PNG a program sent into RGBA pixels, refusing one
// whose pixels alone would not fit the terminal's images.
func decodePNG(data []byte) (*libghostty.SysImage, error) {
	c, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if uint64(c.Width)*uint64(c.Height)*4 > kittyImageBytes {
		return nil, fmt.Errorf("a %d×%d PNG is too large", c.Width, c.Height)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	rgba, ok := img.(*image.NRGBA)
	if !ok || rgba.Stride != 4*rgba.Rect.Dx() {
		rgba = image.NewNRGBA(image.Rect(0, 0, c.Width, c.Height))
		draw.Draw(rgba, rgba.Rect, img, img.Bounds().Min, draw.Src)
	}
	return &libghostty.SysImage{Width: uint32(c.Width), Height: uint32(c.Height), Data: rgba.Pix}, nil
}

// kittySegment is part of what a program printed: vt for the server's
// terminal, out for the streams, nil when it is vt too.
type kittySegment struct{ vt, out []byte }

// kittyRewriter finds, in what a program prints, the Kitty graphics
// commands whose image is in a file, a temporary file or shared memory,
// which a client may not be able to read, and does with them what Rex's
// server does: a PNG file's command becomes one carrying the PNG for the
// terminal and the streams alike, and any other goes to the terminal as
// it is and to the streams made quiet, so that no client answers it.
type kittyRewriter struct {
	held []byte // the start of a command, or of its introducer, still to be known
	pass bool   // inside a command that goes through as it is
	one  [1]kittySegment
}

const kittyIntro = "\x1b_G"

// rewrite returns what p, after what came before it, becomes.
func (k *kittyRewriter) rewrite(p []byte) []kittySegment {
	// Most output has no command, and none of one's start at its end: it
	// goes through as it is, not copied, in a segment valid until the next
	// call.
	if len(k.held) == 0 && !k.pass && len(p) > 0 && !bytes.Contains(p, []byte(kittyIntro)) &&
		!bytes.HasSuffix(p, []byte(kittyIntro[:1])) && !bytes.HasSuffix(p, []byte(kittyIntro[:2])) {
		k.one[0] = kittySegment{vt: p}
		return k.one[:]
	}
	buf := p
	if len(k.held) > 0 {
		buf = append(k.held, p...)
		k.held = nil
	}
	var segs []kittySegment
	same := func(b []byte) {
		if len(b) == 0 {
			return
		}
		if n := len(segs); n > 0 && segs[n-1].out == nil {
			segs[n-1].vt = append(segs[n-1].vt, b...)
			return
		}
		segs = append(segs, kittySegment{vt: append([]byte(nil), b...)})
	}
	for len(buf) > 0 {
		if k.pass {
			// A string ends at ESC (ST or anything after), CAN or SUB.
			i := bytes.IndexAny(buf, "\x1b\x18\x1a")
			if i < 0 {
				same(buf)
				return segs
			}
			same(buf[:i])
			buf = buf[i:]
			k.pass = false
			if buf[0] != 0x1b {
				same(buf[:1])
				buf = buf[1:]
			}
		}
		i := bytes.Index(buf, []byte(kittyIntro))
		if i < 0 {
			keep := 0
			for n := 1; n < len(kittyIntro) && n <= len(buf); n++ {
				if bytes.HasSuffix(buf, []byte(kittyIntro[:n])) {
					keep = n
				}
			}
			same(buf[:len(buf)-keep])
			k.held = append([]byte(nil), buf[len(buf)-keep:]...)
			return segs
		}
		same(buf[:i])
		buf = buf[i:]
		end := bytes.IndexAny(buf[len(kittyIntro):], ";\x1b\x18\x1a")
		if end < 0 && len(buf) < maxKittyCommand {
			k.held = append([]byte(nil), buf...)
			return segs
		}
		if end < 0 || !kittyIndirect(string(buf[len(kittyIntro):len(kittyIntro)+end])) {
			same(buf[:len(kittyIntro)])
			buf = buf[len(kittyIntro):]
			k.pass = true
			continue
		}
		st := bytes.Index(buf, []byte("\x1b\\"))
		if st < 0 && len(buf) < maxKittyCommand {
			k.held = append([]byte(nil), buf...)
			return segs
		}
		if st < 0 {
			same(buf[:len(kittyIntro)])
			buf = buf[len(kittyIntro):]
			k.pass = true
			continue
		}
		cmd := buf[:st+2]
		buf = buf[st+2:]
		vt, out := kittyCommand(cmd)
		segs = append(segs, kittySegment{vt: vt, out: out})
	}
	return segs
}

// kittyKeys reads a command's control data, "a=T,t=f,…", into its keys in
// order.
func kittyKeys(control string) [][2]string {
	var keys [][2]string
	for kv := range strings.SplitSeq(control, ",") {
		k, v, _ := strings.Cut(kv, "=")
		keys = append(keys, [2]string{k, v})
	}
	return keys
}

func kittyKey(keys [][2]string, name string) string {
	v := ""
	for _, kv := range keys {
		if kv[0] == name {
			v = kv[1]
		}
	}
	return v
}

// kittyIndirect reports whether a command's image is in a file, a
// temporary file or shared memory. Windows has no POSIX shared memory,
// and Rex's there passes such a command on as it is.
func kittyIndirect(control string) bool {
	t := kittyKey(kittyKeys(control), "t")
	return t == "f" || t == "t" || t == "s" && runtime.GOOS != "windows"
}

// kittyCommand returns what one whole command whose image is not in it
// becomes for the terminal and for the streams.
func kittyCommand(cmd []byte) (vt, out []byte) {
	body := string(cmd[len(kittyIntro) : len(cmd)-2])
	control, payload, _ := strings.Cut(body, ";")
	keys := kittyKeys(control)
	if kittyKey(keys, "a") != "q" {
		if data, err := readKittyMedium(keys, payload); err == nil {
			return kittyDirect(keys, data), nil
		}
	}
	if kittyKey(keys, "q") == "2" {
		return cmd, cmd
	}
	quiet := []byte(kittyIntro + "q=2")
	for _, kv := range keys {
		if kv[0] != "q" {
			quiet = append(quiet, ","+kv[0]+"="+kv[1]...)
		}
	}
	quiet = append(quiet, body[len(control):]...)
	return cmd, append(quiet, "\x1b\\"...)
}

// kittyChunk is how many base64 characters each command of a rewritten
// image carries, as in Rex's.
const kittyChunk = 4096

// kittyDirect is a command that carries data, in place of the one keys
// are from: in chunks, the first with the command's keys, the rest with
// its q.
func kittyDirect(keys [][2]string, data []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(data)
	q := ""
	if v := kittyKey(keys, "q"); v != "" {
		q = ",q=" + v
	}
	var b []byte
	for first := true; first || enc != ""; first = false {
		chunk := enc[:min(len(enc), kittyChunk)]
		enc = enc[len(chunk):]
		more := "0"
		if enc != "" {
			more = "1"
		}
		if first {
			b = append(b, kittyIntro+"t=d,m="+more...)
			for _, kv := range keys {
				switch kv[0] {
				case "t", "m", "S", "O":
				default:
					b = append(b, ","+kv[0]+"="+kv[1]...)
				}
			}
		} else {
			b = append(b, kittyIntro+"m="+more+q...)
		}
		b = append(b, ';')
		b = append(b, chunk...)
		b = append(b, "\x1b\\"...)
	}
	return b
}

var pngSignature = []byte("\x89PNG\r\n\x1a\n")

// readKittyMedium reads the PNG a command names in a file or a temporary
// file, removing a temporary file once read. As Rex's, it reads PNGs
// alone, so that no other file of the user's reaches a client.
// shortcut: shared memory and a file's part (S, O) go through quiet, as if unreadable; Rex reads shared memory and compresses it, read it (shm_open) if a program needs it.
func readKittyMedium(keys [][2]string, payload string) ([]byte, error) {
	t := kittyKey(keys, "t")
	if (t != "f" && t != "t") || kittyKey(keys, "f") != "100" || kittyKey(keys, "o") != "" ||
		kittyKey(keys, "S") != "" || kittyKey(keys, "O") != "" {
		return nil, errors.New("not a PNG file")
	}
	name, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || !filepath.IsAbs(string(name)) {
		return nil, errors.New("not a path")
	}
	path, err := filepath.EvalSymlinks(string(name))
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{"/proc/", "/sys/", "/dev/"} {
		if strings.HasPrefix(path, dir) {
			return nil, errors.New("a system file")
		}
	}
	if t == "t" && (!strings.Contains(path, "tty-graphics-protocol") || !inTempDir(path)) {
		return nil, errors.New("not a temporary file")
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > kittyImageBytes {
		return nil, errors.New("not a file to read")
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(data, pngSignature) {
		return nil, errors.New("not a PNG")
	}
	if t == "t" {
		os.Remove(path)
	}
	return data[:pngLen(data)], nil
}

// pngLen is how long the PNG data starts with is: up to its IEND chunk,
// or all of data if that is not there.
func pngLen(data []byte) int {
	for i := len(pngSignature); i+12 <= len(data); {
		n := int(binary.BigEndian.Uint32(data[i:]))
		end := i + 12 + n
		if n < 0 || end > len(data) {
			break
		}
		if string(data[i+4:i+8]) == "IEND" {
			return end
		}
		i = end
	}
	return len(data)
}

// inTempDir reports whether path is in a directory of temporary files.
func inTempDir(path string) bool {
	for _, dir := range []string{os.TempDir(), "/tmp", "/dev/shm"} {
		if d, err := filepath.EvalSymlinks(dir); err == nil && strings.HasPrefix(path, d+string(filepath.Separator)) {
			return true
		}
	}
	return false
}
