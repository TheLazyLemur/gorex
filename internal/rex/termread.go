//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"go.mitchellh.com/libghostty"
)

// The terminal's methods that read what it holds: its screen, title,
// reported directory, size, modes and input mode, and the results and
// copies kept for reading in parts.

type formatIn struct {
	Area                 *formatArea `json:"area,omitempty" jsonschema:"Only this part of the terminal, both ends included, given in either order; the whole scrollback and live screen when left out. Servers before API revision 37 ignore it." rex:"terminal.Area"`
	Format               string      `json:"format,omitempty" jsonschema:"text for plain text, html for HTML with inline styles, or vt for escape sequences that draw the screen with its colours and styles; text when left out." rex:"terminal.FormatKind"`
	Trim                 bool        `json:"trim,omitempty" jsonschema:"Remove the spaces that end each line."`
	Unwrap               bool        `json:"unwrap,omitempty" jsonschema:"Join the lines the terminal wrapped, so that each line is one the program wrote."`
	ExtraCharsets        bool        `json:"extra_charsets,omitempty" jsonschema:"With vt, include the character sets chosen."`
	ExtraCursor          bool        `json:"extra_cursor,omitempty" jsonschema:"With vt, include where the cursor is."`
	ExtraHyperlink       bool        `json:"extra_hyperlink,omitempty" jsonschema:"With vt, include the hyperlink in effect at the cursor."`
	ExtraKeyboard        bool        `json:"extra_keyboard,omitempty" jsonschema:"With vt, include keyboard modes such as modifyOtherKeys."`
	ExtraKittyKeyboard   bool        `json:"extra_kitty_keyboard,omitempty" jsonschema:"With vt, include the Kitty keyboard protocol's state."`
	ExtraModes           bool        `json:"extra_modes,omitempty" jsonschema:"With vt, include the modes that differ from their defaults."`
	ExtraPalette         bool        `json:"extra_palette,omitempty" jsonschema:"With vt, include the colour palette."`
	ExtraProtection      bool        `json:"extra_protection,omitempty" jsonschema:"With vt, include the character protection mode."`
	ExtraPwd             bool        `json:"extra_pwd,omitempty" jsonschema:"With vt, include the working directory reported."`
	ExtraScrollingRegion bool        `json:"extra_scrolling_region,omitempty" jsonschema:"With vt, include the scrolling region."`
	ExtraStyle           bool        `json:"extra_style,omitempty" jsonschema:"With vt, include the text style in effect at the cursor."`
	ExtraTabstops        bool        `json:"extra_tabstops,omitempty" jsonschema:"With vt, include the tab stops."`
	MaxBytes             int         `json:"max_bytes,omitempty" jsonschema:"The most bytes of content, measured as a JSON string, up to 983040. When more remains, the result has an id, and blob_read gives the rest. Zero or left out, the whole output, or too_large when it does not fit."`
}

// formatArea is a part of the terminal for format.
type formatArea struct {
	From      *position `json:"from,omitempty" jsonschema:"The first cell, cursor or a point; the first cell of the scrollback when left out."`
	To        *position `json:"to,omitempty" jsonschema:"The last cell, cursor or a point; the last cell of the live screen when left out."`
	Rectangle bool      `json:"rectangle,omitempty" jsonschema:"Whether the area is the block of cells with from and to at opposite corners, rather than every cell between them read as text."`
}

// position is a cell of the terminal: the string cursor, or a point whose
// tag says where x and y count from.
type position struct {
	name string
	Tag  string `json:"tag"`
	X    uint16 `json:"x"`
	Y    uint32 `json:"y"`
}

func (p *position) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		return json.Unmarshal(b, &p.name)
	}
	type point position
	return json.Unmarshal(b, (*point)(p))
}

// pointTags are the tags a position's point may have.
var pointTags = map[string]libghostty.PointTag{"active": libghostty.PointTagActive, "screen": libghostty.PointTagScreen, "history": libghostty.PointTagHistory}

// check refuses a position, the area's end named end, that is neither
// the cursor nor a point.
func (p *position) check(end string) error {
	if p == nil {
		return nil
	}
	_, known := pointTags[p.Tag]
	switch {
	case p.name == "cursor":
		return nil
	case p.name != "":
		return apiErr(CodeBadRequest, "input: validating: area: %s: unknown position %q, want \"cursor\" or a point such as {\"tag\": \"active\", \"x\": 0, \"y\": 0}", end, p.name)
	case p.Tag == "":
		return apiErr(CodeBadRequest, "input: validating: area: %s: position has no tag, want \"active\", \"screen\", or \"history\"", end)
	case !known:
		return apiErr(CodeBadRequest, "input: validating: area: %s: unknown position tag %q, want \"active\", \"screen\", or \"history\"", end, p.Tag)
	}
	return nil
}

// point is the cell p names in t, the area's end named end, or fails
// when the cell lies outside the terminal.
func (p *position) point(t *libghostty.Terminal, end string) (libghostty.Point, error) {
	if p.name == "cursor" {
		x, _ := t.CursorX()
		y, _ := t.CursorY()
		return libghostty.Point{Tag: libghostty.PointTagActive, X: x, Y: uint32(y)}, nil
	}
	tag := pointTags[p.Tag]
	cols, _ := t.Cols()
	active, _ := t.Rows()
	screen, _ := t.TotalRows()
	history, _ := t.ScrollbackRows()
	rows := map[libghostty.PointTag]uint{libghostty.PointTagActive: uint(active), libghostty.PointTagScreen: screen, libghostty.PointTagHistory: history}[tag]
	switch {
	case p.X >= cols:
		return libghostty.Point{}, apiErr(CodeBadRequest, "%s: position %s %d,%d is outside the terminal, which is %d columns wide", end, p.Tag, p.X, p.Y, cols)
	case rows == 0:
		return libghostty.Point{}, apiErr(CodeBadRequest, "%s: position %s %d,%d is outside the terminal, which has no %s rows", end, p.Tag, p.X, p.Y, p.Tag)
	case uint(p.Y) >= rows:
		return libghostty.Point{}, apiErr(CodeBadRequest, "%s: position %s %d,%d is outside the terminal, whose %s rows are numbered 0 to %d", end, p.Tag, p.X, p.Y, p.Tag, rows-1)
	}
	return libghostty.Point{Tag: tag, X: p.X, Y: p.Y}, nil
}

// selection is the area of t that a, if set, covers.
func (a *formatArea) selection(t *libghostty.Terminal) (*libghostty.Selection, error) {
	if a == nil {
		return nil, nil
	}
	cols, _ := t.Cols()
	rows, _ := t.Rows()
	from, to := libghostty.Point{Tag: libghostty.PointTagScreen}, libghostty.Point{Tag: libghostty.PointTagActive, X: cols - 1, Y: uint32(rows) - 1}
	var err error
	if a.From != nil {
		if from, err = a.From.point(t, "from"); err != nil {
			return nil, err
		}
	}
	if a.To != nil {
		if to, err = a.To.point(t, "to"); err != nil {
			return nil, err
		}
	}
	start, err := t.GridRef(from)
	if err != nil {
		return nil, err
	}
	end, err := t.GridRef(to)
	if err != nil {
		return nil, err
	}
	// The formatter takes the ends in order; Rex takes them either way.
	return t.SelectionOrdered(&libghostty.Selection{Start: *start, End: *end, Rectangle: a.Rectangle}, libghostty.SelectionOrderForward)
}

// formatOut is format's result: total and eof go only with max_bytes,
// eof only when set, as Rex sends it.
type formatOut struct {
	Content string `json:"content" jsonschema:"The screen and scrollback in the format asked for; only their start when id is set."`
	ID      uint64 `json:"id,omitempty" jsonschema:"Set only when more remains: blob_read with this id, from offset the length of content in bytes, reads the rest."`
	Total   int    `json:"total,omitempty" jsonschema:"The whole output's length in bytes; only with max_bytes."`
	EOF     bool   `json:"eof,omitempty" jsonschema:"Set when content is the whole output; only with max_bytes."`
}

type partIn struct {
	ID       uint64 `json:"id,omitempty" jsonschema:"The result to read, from the reply or event that named it; zero or left out, the newest."`
	Offset   int    `json:"offset,omitempty" jsonschema:"Where to start, in bytes from the result's start: add the length of the data read to read on."`
	MaxBytes int    `json:"max_bytes,omitempty" jsonschema:"The most bytes of data, measured as a JSON string; 49152 when zero or left out, and at most 983040."`
}

type partOut struct {
	ID    uint64 `json:"id" jsonschema:"The result read, to name in the next requests so that every part comes from it."`
	Data  string `json:"data" jsonschema:"The text from offset, never ending inside a character, and maybe shorter than max_bytes with more to read."`
	Total int    `json:"total" jsonschema:"The whole result's length in bytes."`
	EOF   bool   `json:"eof" jsonschema:"Whether data reaches the result's end."`
}

type processRef struct {
	PID  int    `json:"pid" jsonschema:"The process ID."`
	Name string `json:"name" jsonschema:"The process's name, as process gives it; compare it with pid, as process IDs are reused."`
}

type titleOut struct {
	Title string      `json:"title" jsonschema:"The title a program set last; empty when none is set."`
	Owner *processRef `json:"owner,omitempty" jsonschema:"The process that set it; left out when no title is set, a reset cleared it, or the server cannot tell."`
}

type pwdOut struct {
	Pwd   string      `json:"pwd,omitempty" jsonschema:"The directory reported: a file:// URL with OSC 7, a path otherwise; left out when none was or a reset cleared it."`
	Owner *processRef `json:"owner,omitempty" jsonschema:"The process that reported it; left out without pwd or when the server cannot tell."`
}

type sizeOut struct {
	Columns    uint32        `json:"columns" jsonschema:"Columns."`
	Rows       uint32        `json:"rows" jsonschema:"Rows."`
	CellWidth  uint32        `json:"cell_width_px" jsonschema:"A cell's width in pixels."`
	CellHeight uint32        `json:"cell_height_px" jsonschema:"A cell's height in pixels."`
	Owner      *ID           `json:"owner" jsonschema:"The block's owner, whose size the terminal takes; null when none."`
	Desired    []desiredSize `json:"desired" jsonschema:"The size each client asked for last, the owner's too, the latest first."`
}

type desiredSize struct {
	ClientID  ID        `json:"client_id" jsonschema:"The client that asked."`
	Columns   uint32    `json:"columns" jsonschema:"Columns asked for."`
	Rows      uint32    `json:"rows" jsonschema:"Rows asked for."`
	UpdatedAt time.Time `json:"updated_at" jsonschema:"When the server got the request."`
}

type modesOut struct {
	Screen string    `json:"screen" jsonschema:"primary, or alternate while a full-screen program has switched to it; take any other value as primary."`
	Modes  []modeOut `json:"modes" jsonschema:"Every mode the terminal keeps, the ANSI ones first, each kind by number; newer servers may add some."`
}

type modeOut struct {
	Name    string `json:"name" jsonschema:"The mode's name, as Ghostty names it."`
	Number  uint16 `json:"number" jsonschema:"The number a program sets or resets it by."`
	ANSI    bool   `json:"ansi,omitempty" jsonschema:"Set for an ANSI mode, which ESC [ number h sets; left out for a DEC private one, set by ESC [ ? number h."`
	Set     bool   `json:"set" jsonschema:"Whether it is on."`
	Default bool   `json:"default,omitempty" jsonschema:"Set when a new terminal has it on, and a reset leaves it so."`
}

type inputModeOut struct {
	Echo      bool `json:"echo" jsonschema:"Whether what is typed shows; a program reading a password turns it off."`
	Canonical bool `json:"canonical" jsonschema:"Whether input reaches the program a line at a time, backspace handled before it."`
	Signals   bool `json:"signals" jsonschema:"Whether keys such as Ctrl+C signal the foreground process instead of reaching it."`
}

// modes are the terminal's modes as Ghostty names them, the ANSI ones
// first, each kind by number.
var modes = []struct {
	name   string
	number uint16
	ansi   bool
}{
	{"disable_keyboard", 2, true}, {"insert", 4, true}, {"send_receive_mode", 12, true}, {"linefeed", 20, true},
	{"cursor_keys", 1, false}, {"132_column", 3, false}, {"slow_scroll", 4, false}, {"reverse_colors", 5, false},
	{"origin", 6, false}, {"wraparound", 7, false}, {"autorepeat", 8, false}, {"mouse_event_x10", 9, false},
	{"cursor_blinking", 12, false}, {"cursor_visible", 25, false}, {"enable_mode_3", 40, false}, {"reverse_wrap", 45, false},
	{"alt_screen_legacy", 47, false}, {"keypad_keys", 66, false}, {"backarrow_key_mode", 67, false},
	{"enable_left_and_right_margin", 69, false}, {"mouse_event_normal", 1000, false}, {"mouse_event_button", 1002, false},
	{"mouse_event_any", 1003, false}, {"focus_event", 1004, false}, {"mouse_format_utf8", 1005, false},
	{"mouse_format_sgr", 1006, false}, {"mouse_alternate_scroll", 1007, false}, {"mouse_format_urxvt", 1015, false},
	{"mouse_format_sgr_pixels", 1016, false}, {"ignore_keypad_with_numlock", 1035, false}, {"alt_esc_prefix", 1036, false},
	{"alt_sends_escape", 1039, false}, {"reverse_wrap_extended", 1045, false}, {"alt_screen", 1047, false},
	{"save_cursor", 1048, false}, {"alt_screen_save_cursor_clear_enter", 1049, false}, {"bracketed_paste", 2004, false},
	{"synchronized_output", 2026, false}, {"grapheme_cluster", 2027, false}, {"report_color_scheme", 2031, false},
	{"report_visibility", 2033, false}, {"in_band_size_reports", 2048, false}, {"kitty_paste_events", 5522, false},
	{"win32_input", 9001, false},
}

// modeDefaults are the modes a new terminal of the server's has on.
var modeDefaults = sync.OnceValue(func() map[libghostty.Mode]bool {
	vt, err := newVT(80, 24)
	if err != nil {
		panic(err)
	}
	defer vt.Close()
	out := map[libghostty.Mode]bool{}
	for _, m := range modes {
		mode := libghostty.NewMode(m.number, m.ansi)
		out[mode], _ = vt.Mode(mode)
	}
	return out
})

const (
	// maxPart is the most a reply carries of a result, and partDefault
	// what blob_read gives when not told.
	maxPart     = 983040
	partDefault = 48 << 10
)

func (s *Server) terminalFormat(_ *ctrl, b *block, in formatIn) (formatOut, error) {
	emit := map[string]libghostty.FormatterFormat{"": libghostty.FormatterFormatPlain, "text": libghostty.FormatterFormatPlain,
		"html": libghostty.FormatterFormatHTML, "vt": libghostty.FormatterFormatVT}
	f, ok := emit[in.Format]
	switch {
	case !ok:
		return formatOut{}, apiErr(CodeBadRequest, "input: validating: unknown format %q, want \"text\", \"html\", or \"vt\"", in.Format)
	case in.MaxBytes < 0:
		return formatOut{}, apiErr(CodeBadRequest, "input: validating: max_bytes %d is negative", in.MaxBytes)
	}
	if in.Area != nil {
		for _, err := range []error{in.Area.From.check("from"), in.Area.To.check("to")} {
			if err != nil {
				return formatOut{}, err
			}
		}
	}
	var extras libghostty.FormatterExtras
	if f == libghostty.FormatterFormatVT {
		for flag, on := range map[libghostty.FormatterExtras]bool{
			libghostty.FormatterExtraCharsets: in.ExtraCharsets, libghostty.FormatterExtraCursor: in.ExtraCursor,
			libghostty.FormatterExtraHyperlink: in.ExtraHyperlink, libghostty.FormatterExtraKeyboard: in.ExtraKeyboard,
			libghostty.FormatterExtraKittyKeyboard: in.ExtraKittyKeyboard, libghostty.FormatterExtraModes: in.ExtraModes,
			libghostty.FormatterExtraPalette: in.ExtraPalette, libghostty.FormatterExtraProtection: in.ExtraProtection,
			libghostty.FormatterExtraPwd: in.ExtraPwd, libghostty.FormatterExtraScrollingRegion: in.ExtraScrollingRegion,
			libghostty.FormatterExtraStyle: in.ExtraStyle, libghostty.FormatterExtraTabstops: in.ExtraTabstops,
		} {
			if on {
				extras |= flag
			}
		}
	}
	b.mu.Lock()
	var out []byte
	err := errors.New("the terminal has closed")
	if !b.closed {
		var sel *libghostty.Selection
		if sel, err = in.Area.selection(b.vt); err == nil {
			out, err = format(b.vt, libghostty.WithFormatterFormat(f), libghostty.WithFormatterTrim(in.Trim),
				libghostty.WithFormatterUnwrap(in.Unwrap), libghostty.WithFormatterExtras(extras), libghostty.WithFormatterSelection(sel))
		}
	}
	b.mu.Unlock()
	if ae := (*APIError)(nil); errors.As(err, &ae) {
		return formatOut{}, err
	}
	if err != nil {
		return formatOut{}, apiErr(CodeInternal, "formatting the terminal: %v", err)
	}
	if in.MaxBytes == 0 {
		if jsonLen(out) > maxPart {
			return formatOut{}, apiErr(CodeTooLarge, "the terminal's content is %d bytes, more than fits in a reply: set max_bytes", len(out))
		}
		return formatOut{Content: string(out)}, nil
	}
	part := cut(out, min(in.MaxBytes, maxPart))
	res := formatOut{Content: string(part), Total: len(out), EOF: len(part) == len(out)}
	if len(part) < len(out) {
		res.ID = b.results.keep(out)
	}
	return res, nil
}

func (s *Server) terminalBlobRead(_ *ctrl, b *block, in partIn) (partOut, error) {
	return b.results.read(in, "result")
}

func (s *Server) terminalClipboardRead(_ *ctrl, b *block, in partIn) (partOut, error) {
	return b.copies.read(in, "clipboard write")
}

func (s *Server) terminalTitle(_ *ctrl, b *block, _ struct{}) (titleOut, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := titleOut{Owner: b.titleBy}
	if !b.closed {
		out.Title, _ = b.vt.Title()
	}
	if out.Title == "" {
		out.Owner = nil
	}
	return out, nil
}

func (s *Server) terminalPwd(_ *ctrl, b *block, _ struct{}) (pwdOut, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := pwdOut{Owner: b.pwdBy}
	if !b.closed {
		out.Pwd, _ = b.vt.Pwd()
	}
	if out.Pwd == "" {
		out.Owner = nil
	}
	return out, nil
}

func (s *Server) terminalSize(_ *ctrl, b *block, _ struct{}) (sizeOut, error) {
	s.mu.Lock()
	out := sizeOut{Desired: []desiredSize{}}
	if owner := s.ownerOf(b.id); owner != "" {
		out.Owner = &owner
	}
	for c, sz := range b.desired {
		out.Desired = append(out.Desired, desiredSize{ClientID: ID(c.id), Columns: uint32(sz.cols), Rows: uint32(sz.rows), UpdatedAt: sz.at})
	}
	s.mu.Unlock()
	slices.SortFunc(out.Desired, func(a, b desiredSize) int { return b.UpdatedAt.Compare(a.UpdatedAt) })
	b.mu.Lock()
	defer b.mu.Unlock()
	out.Columns, out.Rows, out.CellWidth, out.CellHeight = uint32(b.cols), uint32(b.rows), uint32(b.cellW), uint32(b.cellH)
	if !b.closed {
		cols, _ := b.vt.Cols()
		rows, _ := b.vt.Rows()
		w, _ := b.vt.WidthPx()
		h, _ := b.vt.HeightPx()
		out.Columns, out.Rows = uint32(cols), uint32(rows)
		out.CellWidth, out.CellHeight = w/uint32(cols), h/uint32(rows)
	}
	return out, nil
}

func (s *Server) terminalModes(_ *ctrl, b *block, _ struct{}) (modesOut, error) {
	out := modesOut{Screen: "primary", Modes: []modeOut{}}
	defaults := modeDefaults()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return out, nil
	}
	if screen, _ := b.vt.ActiveScreen(); screen == libghostty.ScreenAlternate {
		out.Screen = "alternate"
	}
	for _, m := range modes {
		mode := libghostty.NewMode(m.number, m.ansi)
		set, _ := b.vt.Mode(mode)
		out.Modes = append(out.Modes, modeOut{Name: m.name, Number: m.number, ANSI: m.ansi, Set: set, Default: defaults[mode]})
	}
	return out, nil
}

func (s *Server) terminalInputMode(_ *ctrl, b *block, _ struct{}) (inputModeOut, error) {
	echo, canonical, signals, err := b.p.inputMode()
	if err != nil {
		return inputModeOut{}, apiErr(CodeNotFound, "the terminal's input mode: %v", err)
	}
	return inputModeOut{Echo: echo, Canonical: canonical, Signals: signals}, nil
}

// format formats a terminal as the options say.
func format(t *libghostty.Terminal, opts ...libghostty.FormatterOption) ([]byte, error) {
	f, err := libghostty.NewFormatter(t, opts...)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Format()
}

// jsonLen is p's length once encoded as a JSON string, without its quotes.
func jsonLen(p []byte) int {
	n := 0
	for len(p) > 0 {
		r, size := utf8.DecodeRune(p)
		n += runeJSONLen(r, size)
		p = p[size:]
	}
	return n
}

func runeJSONLen(r rune, size int) int {
	switch {
	case r == '"' || r == '\\' || r == '\b' || r == '\f' || r == '\n' || r == '\r' || r == '\t':
		return 2
	case r < 0x20:
		return 6
	case r == utf8.RuneError && size == 1:
		return 3 // replaced by U+FFFD
	}
	return size
}

// cut returns the longest start of p, ending between characters, whose
// length as a JSON string is at most n.
func cut(p []byte, n int) []byte {
	used, i := 0, 0
	for i < len(p) {
		r, size := utf8.DecodeRune(p[i:])
		if used+runeJSONLen(r, size) > n {
			break
		}
		used += runeJSONLen(r, size)
		i += size
	}
	return p[:i]
}

// blobs keeps results for reading in parts, each for a while.
type blobs struct {
	mu   sync.Mutex
	ttl  time.Duration
	last uint64
	kept map[uint64]blob
}

type blob struct {
	data    []byte
	expires time.Time
}

func newBlobs(keep time.Duration) *blobs { return &blobs{ttl: keep, kept: map[uint64]blob{}} }

// keep keeps data, returning its ID.
func (bs *blobs) keep(data []byte) uint64 {
	bs.mu.Lock()
	defer bs.mu.Unlock()
	now := time.Now()
	for id, b := range bs.kept {
		if now.After(b.expires) {
			delete(bs.kept, id)
		}
	}
	bs.last++
	bs.kept[bs.last] = blob{data: data, expires: now.Add(bs.ttl)}
	return bs.last
}

// read reads a part of a result kept; what names the results in errors.
func (bs *blobs) read(in partIn, what string) (partOut, error) {
	switch {
	case in.Offset < 0:
		return partOut{}, apiErr(CodeBadRequest, "input: validating: offset %d is negative", in.Offset)
	case in.MaxBytes < 0:
		return partOut{}, apiErr(CodeBadRequest, "input: validating: max_bytes %d is negative", in.MaxBytes)
	}
	bs.mu.Lock()
	id := in.ID
	if id == 0 {
		for k, b := range bs.kept {
			if k > id && time.Now().Before(b.expires) {
				id = k
			}
		}
	}
	b, ok := bs.kept[id]
	bs.mu.Unlock()
	switch {
	case !ok && in.ID == 0:
		return partOut{}, apiErr(CodeNotFound, "not found: no %s is stored", what)
	case !ok || time.Now().After(b.expires):
		return partOut{}, apiErr(CodeNotFound, "%s %d", what, in.ID)
	}
	max := in.MaxBytes
	if max == 0 {
		max = partDefault
	}
	start := min(in.Offset, len(b.data))
	part := cut(b.data[start:], min(max, maxPart))
	return partOut{ID: id, Data: string(part), Total: len(b.data), EOF: start+len(part) == len(b.data)}, nil
}
