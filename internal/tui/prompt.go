package tui

import (
	"strings"
	"unicode"
)

// Prompt is a line of text a person edits on a UI's last row.
type Prompt struct {
	Title string

	text []Unit
	// at is the unit the cursor is on, and off the first one shown.
	at, off int
}

// Text is what the person has typed.
func (p *Prompt) Text() string { return Join(p.text) }

// insert types text at the cursor.
func (p *Prompt) insert(text string) {
	// The units before and after it may join with it, so all are cut again.
	before := Join(p.text[:p.at]) + strings.Map(func(r rune) rune {
		if unseen(r) {
			return -1
		}
		return r
	}, text)
	head, err := Units(before)
	if err != nil {
		return
	}
	all, err := Units(before + Join(p.text[p.at:]))
	if err != nil {
		return
	}
	p.text, p.at = all, min(len(head), len(all))
}

// word is where the word before the cursor, or after it, ends: past what
// is no letter or digit, then past what is.
func (p *Prompt) word(step int) int {
	in := func(i int) bool {
		if step < 0 {
			i--
		}
		return i >= 0 && i < len(p.text)
	}
	letter := func(i int) bool {
		if step < 0 {
			i--
		}
		r := []rune(p.text[i].Text)[0]
		return p.text[i].Width == 0 || unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
	}
	i := p.at
	for in(i) && !letter(i) {
		i += step
	}
	for in(i) && letter(i) {
		i += step
	}
	return i
}

// cut deletes the text between the cursor and another place.
func (p *Prompt) cut(to int) {
	a, b := min(p.at, to), max(p.at, to)
	a, b = max(a, 0), min(b, len(p.text))
	p.text = append(p.text[:a:a], p.text[b:]...)
	p.at = a
}

// Handle edits the text as a key or a paste says; done is whether that ended
// the prompt, and ok whether it was with enter.
func (p *Prompt) Handle(e Event) (done, ok bool) {
	if e.Kind == Paste {
		p.insert(e.Text)
		return false, false
	}
	switch e.Key() {
	case "enter":
		return true, true
	case "esc", "ctrl+c", "ctrl+g":
		return true, false
	case "left", "ctrl+b":
		p.at = max(p.at-1, 0)
	case "right", "ctrl+f":
		p.at = min(p.at+1, len(p.text))
	case "home", "ctrl+a":
		p.at = 0
	case "end", "ctrl+e":
		p.at = len(p.text)
	case "alt+left", "ctrl+left", "alt+b":
		p.at = p.word(-1)
	case "alt+right", "ctrl+right", "alt+f":
		p.at = p.word(1)
	case "backspace", "ctrl+h":
		p.cut(p.at - 1)
	case "delete", "ctrl+d":
		p.cut(p.at + 1)
	case "ctrl+w", "alt+backspace":
		p.cut(p.word(-1))
	case "alt+d":
		p.cut(p.word(1))
	case "ctrl+k":
		p.cut(len(p.text))
	case "ctrl+u":
		p.cut(0)
	default:
		if e.Text != "" {
			p.insert(e.Text)
		}
	}
	return false, false
}

// window is the units shown from off, which need so many columns, in width
// columns, as where they end, and whether text is cut there; the cursor past
// the text takes a column.
func (p *Prompt) window(off, need, width int) (end int, cut bool) {
	if off > 0 {
		width--
	}
	rest := p.text[off:]
	if p.at == len(p.text) {
		need++
	}
	if need <= width {
		return len(p.text), false
	}
	return off + len(Prefix(rest, max(width-1, 1))), true
}

// Draw draws the prompt over a row.
func (p *Prompt) Draw(row Frame) {
	row.Fill(Style{})
	if room := row.Width/2 - 3; p.Title != "" && room > 1 {
		title, err := visible(p.Title)
		if err != nil {
			title = nil
		}
		shown := Join(title)
		if Width(title) > room {
			shown = Join(Prefix(title, room-1)) + "…"
		}
		next, _ := row.Print(1, 1, Span{" " + shown + " ", Style{Bold: true, Reverse: true}})
		row = row.Cut(next, 0, row.Width, 1)
	}
	p.off = min(p.off, p.at)
	need := Width(p.text[p.off:]) // from p.off
	for before := Width(p.text[p.off:p.at]); p.off < p.at; p.off++ {
		if before <= row.Width { // else the cursor is out of sight for sure
			if end, cut := p.window(p.off, need, row.Width); p.at < end || !cut {
				break
			}
		}
		before -= p.text[p.off].Width
		need -= p.text[p.off].Width
	}
	for p.off > 0 {
		more := need + p.text[p.off-1].Width
		if _, cut := p.window(p.off-1, more, row.Width); cut {
			break
		}
		p.off--
		need = more
	}
	end, cut := p.window(p.off, need, row.Width)
	x := 1
	if p.off > 0 && row.Width > 1 {
		x, _ = row.Print(x, 1, Span{"…", Style{Dim: true}})
	}
	at := p.at // past what does not show
	for at < len(p.text) && p.text[at].Width == 0 {
		at++
	}
	for i := p.off; i < end; i++ {
		x, _ = row.Print(x, 1, Span{p.text[i].Text, Style{Reverse: i == at}})
	}
	if at == len(p.text) {
		x, _ = row.Print(x, 1, Span{" ", Style{Reverse: true}})
	}
	if cut {
		row.Print(x, 1, Span{"…", Style{Dim: true}})
	}
}
