package lua

import "strings"

// Lua patterns, matched directly as C Lua 5.1's lstrlib.c matches them: the
// pattern is read as matching reaches it, so a malformed part that matching
// never reaches raises nothing, and an error is Rex's message alone.

const (
	patternMaxCaptures = 32
	// patternMaxCalls is how deep matching may recurse, as Lua's MAXCCALLS.
	patternMaxCalls = 200

	capUnfinished = -1
	capPosition   = -2
)

// patCapture is where a capture starts in the source and its length, or
// capUnfinished or capPosition.
type patCapture struct {
	init, len int
}

type matchState struct {
	steps  uint // of match so far
	L      *LState
	src, p string
	// anchor is a leading ^, which p no longer has.
	anchor bool
	// plain is a pattern of text alone, found as text.
	plain bool
	// lead is a first item of one character or %class that must match
	// once, so a match can only start where it does.
	lead  bool
	depth int
	level int
	caps  [patternMaxCaptures]patCapture
}

func (ms *matchState) init(L *LState, src, p string) {
	ms.L, ms.src = L, src
	ms.anchor = len(p) > 0 && p[0] == '^'
	if ms.anchor {
		p = p[1:]
	}
	ms.p = p
	// ')' too, which raises once matching reaches it.
	ms.plain = !ms.anchor && !strings.ContainsAny(p, "^$*+?.([%-)")
	ms.lead = !ms.anchor && !ms.plain && leadItem(p)
}

// leadItem is whether p starts with a lone character or %class that must
// match once. Matching fails at such an item without reading further, so
// skipping where it cannot match changes no error.
func leadItem(p string) bool {
	n := 1
	switch {
	case p == "":
		return false
	case p[0] == '%':
		if len(p) < 2 || p[1] == 'b' || p[1] == 'f' || '0' <= p[1] && p[1] <= '9' {
			return false
		}
		n = 2
	case strings.IndexByte("^$*+?.([-)", p[0]) >= 0:
		return false
	}
	return len(p) == n || strings.IndexByte("*?-", p[n]) < 0
}

// find is the first match at or after s: where it starts and ends, with its
// captures in ms.caps[:ms.level], or -1, -1 for none.
func (ms *matchState) find(s int) (int, int) {
	// Afresh for each search: a raised error leaves depth where it was.
	ms.depth = patternMaxCalls
	if s > len(ms.src) {
		return -1, -1
	}
	if ms.plain {
		ms.level = 0
		i := strings.Index(ms.src[s:], ms.p)
		if i < 0 {
			return -1, -1
		}
		return s + i, s + i + len(ms.p)
	}
	for ; s <= len(ms.src); s++ {
		if ms.lead {
			if s = ms.skip(s); s == len(ms.src) {
				break
			}
		}
		ms.level = 0
		if e := ms.match(s, 0); e != -1 {
			return s, e
		}
		if ms.anchor {
			break
		}
	}
	return -1, -1
}

// skip is the first position from s where the lead item matches, or the
// source's end.
func (ms *matchState) skip(s int) int {
	if ms.p[0] != '%' {
		if i := strings.IndexByte(ms.src[s:], ms.p[0]); i >= 0 {
			return s + i
		}
		return len(ms.src)
	}
	for s < len(ms.src) && !matchClass(ms.src[s], ms.p[1]) {
		s++
	}
	return s
}

func (ms *matchState) raise(message string) { ms.L.RaiseError(message) }

func (ms *matchState) match(s, p int) int {
	// Some patterns take longer than anyone waits: the context ends them.
	if ms.steps++; ms.steps&1023 == 0 && ms.L.ctx != nil && ms.L.ctx.Err() != nil {
		ms.raise(ms.L.ctx.Err().Error())
	}
	if ms.depth == 0 {
		ms.raise("pattern too complex")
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
				return ms.startCapture(s, p+2, capPosition)
			}
			return ms.startCapture(s, p+1, capUnfinished)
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
					ms.raise("missing '[' after '%f' in pattern")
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
			ms.raise("malformed pattern (ends with '%')")
		}
		return p + 1
	case '[':
		if p < len(ms.p) && ms.p[p] == '^' {
			p++
		}
		// The first character, even ']', is in the set.
		for {
			if p == len(ms.p) {
				ms.raise("malformed pattern (missing ']')")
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
	if ms.level >= patternMaxCaptures {
		ms.raise("too many captures")
	}
	ms.caps[ms.level] = patCapture{s, what}
	ms.level++
	res := ms.match(s, p)
	if res == -1 {
		ms.level--
	}
	return res
}

func (ms *matchState) endCapture(s, p int) int {
	l := ms.captureToClose()
	ms.caps[l].len = s - ms.caps[l].init
	res := ms.match(s, p)
	if res == -1 {
		ms.caps[l].len = capUnfinished
	}
	return res
}

func (ms *matchState) captureToClose() int {
	for l := ms.level - 1; l >= 0; l-- {
		if ms.caps[l].len == capUnfinished {
			return l
		}
	}
	ms.raise("invalid pattern capture")
	return 0
}

// matchBalance is %b with its two characters at p.
func (ms *matchState) matchBalance(s, p int) int {
	if p+1 >= len(ms.p) {
		ms.raise("unbalanced pattern")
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
	if i < 0 || i >= ms.level || ms.caps[i].len == capUnfinished {
		ms.raise("invalid capture index")
	}
	c := ms.caps[i]
	// A position capture's length, unsigned in C, never fits.
	if c.len < 0 || len(ms.src)-s < c.len || ms.src[c.init:c.init+c.len] != ms.src[s:s+c.len] {
		return -1
	}
	return s + c.len
}

// captureSpan is capture i, from 0, of the match from s to e: where it
// starts and its length, or capPosition. With no captures, capture 0 is the
// whole match. Only reading an unfinished capture raises.
func (ms *matchState) captureSpan(i, s, e int) (int, int) {
	if i >= ms.level {
		if i > 0 {
			ms.raise("invalid capture index")
		}
		return s, e - s
	}
	c := ms.caps[i]
	if c.len == capUnfinished {
		ms.raise("unfinished capture")
	}
	return c.init, c.len
}

// capture is capture i of the match from s to e as a Lua value.
func (ms *matchState) capture(i, s, e int) LValue {
	init, n := ms.captureSpan(i, s, e)
	if n == capPosition {
		return LNumber(init + 1)
	}
	return LString(ms.src[init : init+n])
}

// pushCaptures pushes the captures of the match from s to e or, with none
// and whole, the whole match.
func (ms *matchState) pushCaptures(s, e int, whole bool) int {
	n := ms.level
	if n == 0 && whole {
		n = 1
	}
	for i := 0; i < n; i++ {
		ms.L.Push(ms.capture(i, s, e))
	}
	return n
}

// addString writes gsub's replacement repl for the match from s to e: %0 is
// the match, %1 to %9 its captures, %% a %, a last % itself, and any other
// % itself and what follows.
func (ms *matchState) addString(b *strings.Builder, repl string, s, e int) {
	for i := 0; i < len(repl); i++ {
		c := repl[i]
		if c != '%' || i+1 == len(repl) {
			b.WriteByte(c)
			continue
		}
		i++
		switch c = repl[i]; {
		case c == '%':
			b.WriteByte('%')
		case c == '0':
			b.WriteString(ms.src[s:e])
		case '1' <= c && c <= '9':
			init, n := ms.captureSpan(int(c-'1'), s, e)
			if n == capPosition {
				b.WriteString(LNumber(init + 1).String())
			} else {
				b.WriteString(ms.src[init : init+n])
			}
		default:
			b.WriteByte('%')
			b.WriteByte(c)
		}
	}
}
