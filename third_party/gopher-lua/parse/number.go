package parse

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// numeral is a Lua 5.1 numeral as Rex's Lua reads one: decimal, or
// hexadecimal with an optional fraction and binary exponent, after an
// optional sign.
var numeral = regexp.MustCompile(`^[+-]?(?:0[xX](?:[0-9a-fA-F]+\.?[0-9a-fA-F]*|\.[0-9a-fA-F]+)(?:[pP][+-]?[0-9]+)?|(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)$`)

// Number reads s as a numeral, with C's spaces around it, as Rex's Lua
// does for literals, tonumber and strings in arithmetic: never inf or
// nan spelt out, and one too big for a float64 an infinity.
func Number(s string) (float64, bool) {
	t := strings.Trim(s, " \t\n\v\f\r")
	if !numeral.MatchString(t) {
		return 0, false
	}
	if lower := strings.ToLower(t); strings.Contains(lower, "x") && !strings.Contains(lower, "p") {
		t += "p0"
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0, false
	}
	return f, true
}
