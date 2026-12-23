package lua

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestAppendFormatMatchesFmt(t *testing.T) {
	cases := []struct {
		format string
		args   []LValue
	}{
		{"%d:%s:%.2f", []LValue{LNumber(7), LString("x"), LNumber(7.0 / 3)}},
		{"%d|%d|%d", []LValue{LNumber(-42.7), LNumber(1e300), LNumber(math.Inf(-1))}},
		{"%f|%.0f|%.f|%.17f", []LValue{LNumber(-0.0), LNumber(2.5), LNumber(-1.5), LNumber(0.1)}},
		{"%s|%s|%s|%s|%s", []LValue{LNumber(1e21), LNumber(1.0 / 3), LNumber(math.NaN()), LNumber(-0.0), LNumber(math.Pow(2, 63))}},
		{"100%% %s\xff", []LValue{LString("é\x00")}},
	}
	for _, c := range cases {
		// given
		// ... a format whose conversions the fast path takes
		L := NewState()
		for _, a := range c.args {
			L.Push(a)
		}
		L.Insert(LString(c.format), 1)
		want := make([]any, len(c.args))
		for i, a := range c.args {
			want[i] = a
		}

		// when
		// ... it is appended to a buffer
		got, ok := appendFormat(nil, L, c.format)

		// then
		// ... the text is fmt's, byte for byte
		if !ok || string(got) != fmt.Sprintf(c.format, want...) {
			t.Errorf("%q: got %q, %v; fmt gives %q", c.format, got, ok, fmt.Sprintf(c.format, want...))
		}
		L.Close()
	}
}

func TestAppendLNumberSpellsAsRex(t *testing.T) {
	// Spellings as Rex's tostring gives them (Rex 1.1.0-preview.3): fixed
	// notation from 1e-4 up to below 1e21, an exponent outside that.
	for _, c := range []struct {
		f    float64
		want string
	}{
		{0.1, "0.1"},
		{1.0 / 3, "0.3333333333333333"},
		{-1.5, "-1.5"},
		{0.0001, "0.0001"},
		{0.00001, "1e-05"},
		{1e-7, "1e-07"},
		{5e-324, "5e-324"},
		{123456789012.5, "123456789012.5"},
		{math.Pow(2, 63), "9223372036854776000"},
		{1e20 + 0.5, "100000000000000000000"},
		{1e21, "1e+21"},
		{math.MaxFloat64, "1.7976931348623157e+308"},
	} {
		// given
		// ... a number that is not a whole number within int64's range

		// when
		// ... it is appended as tostring spells it
		got := string(appendLNumber(nil, LNumber(c.f)))

		// then
		// ... it is spelt as Rex spells it
		if got != c.want {
			t.Errorf("%v: got %q, Rex gives %q", c.f, got, c.want)
		}
	}
}

func TestConcatJoinsRunsLongAndShort(t *testing.T) {
	// given
	// ... joins of strings and numbers, one short of 64 bytes and one past it
	L := NewState()
	defer L.Close()
	long := strings.Repeat("x", 100)

	// when
	// ... .. joins them
	err := L.DoString(`local long = string.rep("x", 100)
		return "a" .. 1 .. 0.5 .. "b", long .. 2^63 .. 1/3 .. long`)

	// then
	// ... each is its parts' spellings, left to right
	if err != nil {
		t.Fatal(err)
	}
	if got := L.Get(-2).String(); got != "a10.5b" {
		t.Errorf("short: got %q", got)
	}
	if got, want := L.Get(-1).String(), long+"9223372036854776000"+"0.3333333333333333"+long; got != want {
		t.Errorf("long: got %q, want %q", got, want)
	}
}
