package rexlua

import (
	"fmt"
	"math"
	"math/big"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// rex.time: the clock and RFC 3339, as seconds from the epoch, floats.

func init() {
	bodies["rex.time.now"] = func(_ *run, L *lua.LState) int {
		L.Push(lua.LNumber(float64(time.Now().UnixNano()) / 1e9))
		return 1
	}
	bodies["rex.time.monotonic"] = func(_ *run, L *lua.LState) int {
		L.Push(lua.LNumber(time.Since(processStart).Seconds()))
		return 1
	}
	bodies["rex.time.format"] = func(_ *run, L *lua.LState) int { return timeFormat(L) }
	bodies["rex.time.parse"] = func(_ *run, L *lua.LState) int { return timeParse(L) }
}

// processStart is where rex.time.monotonic counts from.
var processStart = time.Now()

const (
	// firstSecond and endSecond bound the years 0000 to 9999.
	firstSecond = -62167219200
	endSecond   = 253402300800
)

// timeFormat is rex.time.format(t): t as RFC 3339 in UTC, to the microsecond.
func timeFormat(L *lua.LState) int {
	n, ok := L.Get(1).(lua.LNumber)
	if !ok {
		return failed(L, fmt.Sprintf("rex.time.format: the time must be a number, got %s", L.Get(1).Type()))
	}
	f := float64(n)
	switch {
	case math.IsNaN(f):
		return failed(L, "rex.time.format: the time is NaN")
	case f < firstSecond || f >= endSecond:
		return failed(L, "rex.time.format: the time is outside the years 0000 to 9999")
	}
	sec := math.Floor(f)
	micro := math.Round((f - sec) * 1e6)
	if micro >= 1e6 {
		sec, micro = sec+1, 0
	}
	t := time.Unix(int64(sec), int64(micro)*1000).UTC()
	L.Push(lua.LString(t.Format("2006-01-02T15:04:05.999999") + "Z"))
	return 1
}

// timeParse is rex.time.parse(text): RFC 3339 as seconds, or nil and why.
func timeParse(L *lua.LState) int {
	s, ok := L.Get(1).(lua.LString)
	if !ok {
		return failed(L, fmt.Sprintf("rex.time.parse: text must be a string, got %s", L.Get(1).Type()))
	}
	secs, why := parseRFC3339(string(s))
	if why != "" {
		return failed(L, fmt.Sprintf("rex.time.parse: %q is not an RFC 3339 time: %s", string(s), why))
	}
	L.Push(lua.LNumber(secs))
	return 1
}

// digits reads s as a number when it is all digits, and says so.
func digits(s string) (n int, ok bool) {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}

// parseRFC3339 reads RFC 3339, with a space or t for the T and a z for
// the Z too, as seconds from the epoch, or says why it cannot, checking
// in the order Rex does: the date, the time, then the offset.
func parseRFC3339(s string) (float64, string) {
	if len(s) < 10 {
		return 0, "it needs a date as YYYY-MM-DD, then a time and an offset"
	}
	year, ok1 := digits(s[0:4])
	month, ok2 := digits(s[5:7])
	day, ok3 := digits(s[8:10])
	if !ok1 || !ok2 || !ok3 || s[4] != '-' || s[7] != '-' {
		return 0, "the date must be YYYY-MM-DD"
	}
	switch {
	case month < 1 || month > 12:
		return 0, "the month is not 01 to 12"
	case day < 1 || day > time.Date(year, time.Month(month)+1, 0, 0, 0, 0, 0, time.UTC).Day():
		return 0, "the day is not in its month"
	case len(s) == 10:
		return 0, "it has a date and no time"
	case !strings.ContainsRune("Tt ", rune(s[10])):
		return 0, "the date and the time must be separated by T or a space"
	}
	rest := s[11:]
	hour, ok1 := digits(rest[:min(2, len(rest))])
	minute, ok2 := digits(rest[min(3, len(rest)):min(5, len(rest))])
	second, ok3 := digits(rest[min(6, len(rest)):min(8, len(rest))])
	if len(rest) < 8 || !ok1 || !ok2 || !ok3 || rest[2] != ':' || rest[5] != ':' {
		return 0, "the time must be hh:mm:ss"
	}
	switch {
	case hour > 23:
		return 0, "the hour is not 00 to 23"
	case minute > 59:
		return 0, "the minute is not 00 to 59"
	case second > 59:
		return 0, "the second is not 00 to 59"
	}
	rest = rest[8:]
	frac := ""
	switch {
	case strings.HasPrefix(rest, ","):
		return 0, "the fraction must start with a dot, not a comma"
	case strings.HasPrefix(rest, "."):
		n := 0
		for n < len(rest)-1 && rest[n+1] >= '0' && rest[n+1] <= '9' {
			n++
		}
		if n == 0 {
			return 0, "the fraction needs a digit after the dot"
		}
		// shortcut: the digits past the fortieth are dropped, which only a
		// tie that long could notice; keep them all if one ever matters.
		frac = rest[1 : 1+min(n, 40)]
		rest = rest[1+n:]
	}
	if rest == "" || !strings.ContainsRune("Zz+-", rune(rest[0])) {
		return 0, "it has no offset, such as Z or +08:00"
	}
	offset := 0
	if rest[0] == 'Z' || rest[0] == 'z' {
		rest = rest[1:]
	} else {
		oh, ok1 := digits(rest[1:min(3, len(rest))])
		om, ok2 := digits(rest[min(4, len(rest)):min(6, len(rest))])
		if len(rest) < 6 || !ok1 || !ok2 || rest[3] != ':' {
			return 0, "the offset must be Z, +hh:mm or -hh:mm"
		}
		if oh > 23 || om > 59 {
			return 0, "the offset is not -23:59 to +23:59"
		}
		offset = oh*3600 + om*60
		if rest[0] == '-' {
			offset = -offset
		}
		rest = rest[6:]
	}
	if rest != "" {
		return 0, "there is more text after the offset"
	}
	unix := time.Date(year, time.Month(month), day, hour, minute, second, 0, time.UTC).Unix() - int64(offset)
	// The seconds and the fraction are added exactly, then rounded once.
	scale := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(len(frac))), nil)
	total := new(big.Int).Mul(big.NewInt(unix), scale)
	if frac != "" {
		f, _ := new(big.Int).SetString(frac, 10)
		total.Add(total, f)
	}
	secs, _ := new(big.Rat).SetFrac(total, scale).Float64()
	return secs, ""
}
