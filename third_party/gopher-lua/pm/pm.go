// Lua pattern match functions for Go, as Lua 5.2's lstrlib.c matches: the
// pattern is read as matching reaches it, so a malformed part that
// matching never reaches raises nothing.
package pm

import "bytes"

const (
	maxCaptures = 32
	// maxCalls is how deep matching may recurse, as Lua's MAXCCALLS.
	maxCalls = 200

	CapUnfinished = -1
	CapPosition   = -2
)

// Error is the message alone, as Rex's Lua gives it, with no position.
type Error struct {
	Message string
}

func (e *Error) Error() string { return e.Message }

func raise(message string) { panic(&Error{message}) }

// Capture is where a capture starts in the source and its length, or
// CapUnfinished or CapPosition.
type Capture struct {
	Init, Len int
}

// MatchData is a match: where it starts and ends in the source, and its
// captures.
type MatchData struct {
	Start, End int
	Captures   []Capture
}

type matchState struct {
	src     []byte
	p       string
	depth   int
	level   int
	capture [maxCaptures]Capture
}

func (ms *matchState) match(s, p int) int {
	if ms.depth == 0 {
		raise("pattern too complex")
	}
	ms.depth--
	s = ms.doMatch(s, p)
	ms.depth++
	return s
}

// doMatch is lstrlib's match, its gotos to init the loop's continues. It
// gives the end of the match, or -1 for none.
func (ms *matchState) doMatch(s, p int) int {
	for p != len(ms.p) {
		switch ms.p[p] {
		case '(':
			if p+1 < len(ms.p) && ms.p[p+1] == ')' {
				return ms.startCapture(s, p+2, CapPosition)
			}
			return ms.startCapture(s, p+1, CapUnfinished)
		case ')':
			return ms.endCapture(s, p+1)
		case '$':
			if p+1 == len(ms.p) {
				if s == len(ms.src) {
					return s
				}
				return -1
			}
		case '%':
			if p+1 == len(ms.p) {
				break
			}
			switch c := ms.p[p+1]; {
			case c == 'b':
				if s = ms.matchBalance(s, p+2); s == -1 {
					return -1
				}
				p += 4
				continue
			case c == 'f':
				p += 2
				if p == len(ms.p) || ms.p[p] != '[' {
					raise("missing '[' after '%f' in pattern")
				}
				ep := ms.classEnd(p)
				// The string's ends count as \0.
				prev, cur := byte(0), byte(0)
				if s > 0 {
					prev = ms.src[s-1]
				}
				if s < len(ms.src) {
					cur = ms.src[s]
				}
				if matchBracketClass(prev, ms.p, p, ep-1) || !matchBracketClass(cur, ms.p, p, ep-1) {
					return -1
				}
				p = ep
				continue
			case '0' <= c && c <= '9':
				if s = ms.matchCapture(s, c); s == -1 {
					return -1
				}
				p += 2
				continue
			}
		}
		// A class and its optional suffix.
		ep := ms.classEnd(p)
		suffix := byte(0)
		if ep < len(ms.p) {
			suffix = ms.p[ep]
		}
		if !ms.singleMatch(s, p, ep) {
			if suffix == '*' || suffix == '?' || suffix == '-' {
				p = ep + 1
				continue
			}
			return -1
		}
		switch suffix {
		case '?':
			if res := ms.match(s+1, ep+1); res != -1 {
				return res
			}
			p = ep + 1
		case '+':
			return ms.maxExpand(s+1, p, ep)
		case '*':
			return ms.maxExpand(s, p, ep)
		case '-':
			return ms.minExpand(s, p, ep)
		default:
			s++
			p = ep
		}
	}
	return s
}

// classEnd is where the class at p ends.
func (ms *matchState) classEnd(p int) int {
	c := ms.p[p]
	p++
	switch c {
	case '%':
		if p == len(ms.p) {
			raise("malformed pattern (ends with '%')")
		}
		return p + 1
	case '[':
		if p < len(ms.p) && ms.p[p] == '^' {
			p++
		}
		// The first character, even ']', is in the set.
		for {
			if p == len(ms.p) {
				raise("malformed pattern (missing ']')")
			}
			c := ms.p[p]
			p++
			if c == '%' && p < len(ms.p) {
				p++
			}
			if p < len(ms.p) && ms.p[p] == ']' {
				return p + 1
			}
		}
	}
	return p
}

func (ms *matchState) singleMatch(s, p, ep int) bool {
	if s >= len(ms.src) {
		return false
	}
	c := ms.src[s]
	switch ms.p[p] {
	case '.':
		return true
	case '%':
		return matchClass(c, ms.p[p+1])
	case '[':
		return matchBracketClass(c, ms.p, p, ep-1)
	}
	return ms.p[p] == c
}

// matchBracketClass is whether the set from '[' at p to ']' at ec takes c.
func matchBracketClass(c byte, pat string, p, ec int) bool {
	sig := true
	if pat[p+1] == '^' {
		sig = false
		p++
	}
	for p++; p < ec; p++ {
		switch {
		case pat[p] == '%':
			p++
			if matchClass(c, pat[p]) {
				return sig
			}
		case pat[p+1] == '-' && p+2 < ec:
			p += 2
			if pat[p-2] <= c && c <= pat[p] {
				return sig
			}
		case pat[p] == c:
			return sig
		}
	}
	return !sig
}

// matchClass is whether %cl takes c, in the C locale; a capital class is
// its letter's complement, and any other cl is itself.
func matchClass(c, cl byte) bool {
	var res bool
	switch cl | 0x20 {
	case 'a':
		res = 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z'
	case 'c':
		res = c <= 0x1F || c == 0x7F
	case 'd':
		res = '0' <= c && c <= '9'
	case 'l':
		res = 'a' <= c && c <= 'z'
	case 'p':
		res = 0x21 <= c && c <= 0x2f || 0x3a <= c && c <= 0x40 || 0x5b <= c && c <= 0x60 || 0x7b <= c && c <= 0x7e
	case 's':
		res = c == ' ' || '\t' <= c && c <= '\r'
	case 'u':
		res = 'A' <= c && c <= 'Z'
	case 'w':
		res = '0' <= c && c <= '9' || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z'
	case 'x':
		res = '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
	case 'z':
		res = c == 0
	default:
		return cl == c
	}
	// Only a letter's cl|0x20 is a class letter, so here cl is a letter.
	if cl <= 'Z' {
		return !res
	}
	return res
}

func (ms *matchState) maxExpand(s, p, ep int) int {
	i := 0
	for ms.singleMatch(s+i, p, ep) {
		i++
	}
	for ; i >= 0; i-- {
		if res := ms.match(s+i, ep+1); res != -1 {
			return res
		}
	}
	return -1
}

func (ms *matchState) minExpand(s, p, ep int) int {
	for {
		if res := ms.match(s, ep+1); res != -1 {
			return res
		}
		if !ms.singleMatch(s, p, ep) {
			return -1
		}
		s++
	}
}

func (ms *matchState) startCapture(s, p, what int) int {
	if ms.level >= maxCaptures {
		raise("too many captures")
	}
	ms.capture[ms.level] = Capture{s, what}
	ms.level++
	res := ms.match(s, p)
	if res == -1 {
		ms.level--
	}
	return res
}

func (ms *matchState) endCapture(s, p int) int {
	l := ms.captureToClose()
	ms.capture[l].Len = s - ms.capture[l].Init
	res := ms.match(s, p)
	if res == -1 {
		ms.capture[l].Len = CapUnfinished
	}
	return res
}

func (ms *matchState) captureToClose() int {
	for l := ms.level - 1; l >= 0; l-- {
		if ms.capture[l].Len == CapUnfinished {
			return l
		}
	}
	raise("invalid pattern capture")
	return 0
}

// matchBalance is %b with its two characters at p.
func (ms *matchState) matchBalance(s, p int) int {
	if p+1 >= len(ms.p) {
		raise("unbalanced pattern")
	}
	if s >= len(ms.src) || ms.src[s] != ms.p[p] {
		return -1
	}
	b, e, cont := ms.p[p], ms.p[p+1], 1
	for s++; s < len(ms.src); s++ {
		if ms.src[s] == e {
			if cont--; cont == 0 {
				return s + 1
			}
		} else if ms.src[s] == b {
			cont++
		}
	}
	return -1
}

// matchCapture is %1 to %9 (or %0, which no capture is).
func (ms *matchState) matchCapture(s int, l byte) int {
	i := int(l) - '1'
	if i < 0 || i >= ms.level || ms.capture[i].Len == CapUnfinished {
		raise("invalid capture index")
	}
	c := ms.capture[i]
	// A position capture's length, unsigned in C, never fits.
	if c.Len < 0 || len(ms.src)-s < c.Len || !bytes.Equal(ms.src[c.Init:c.Init+c.Len], ms.src[s:s+c.Len]) {
		return -1
	}
	return s + c.Len
}

/* API {{{ */

// Find gives up to limit matches (all when limit is -1) of pattern p in
// src from offset, each after the last; a leading ^ anchors p at offset.
func Find(p string, src []byte, offset, limit int) (matches []*MatchData, err error) {
	defer func() {
		if v := recover(); v != nil {
			if perr, ok := v.(*Error); ok {
				err = perr
			} else {
				panic(v)
			}
		}
	}()
	anchor := len(p) > 0 && p[0] == '^'
	if anchor {
		p = p[1:]
	}
	ms := &matchState{src: src, p: p, depth: maxCalls}
	for s := offset; s <= len(src) && len(matches) != limit; {
		ms.level = 0
		e := ms.match(s, 0)
		if e != -1 {
			matches = append(matches, &MatchData{s, e, append([]Capture(nil), ms.capture[:ms.level]...)})
		}
		if anchor {
			break
		}
		if e > s {
			s = e
		} else {
			s++
		}
	}
	return
}

/* }}} */
