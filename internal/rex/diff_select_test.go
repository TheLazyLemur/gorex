//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
)

// selecting is a scenario of selections with the mouse in a 40×10 block
// that shows text and then prints what is typed into it, a line at a time.
// Its last line is "the very END", whose last word is what is selected
// last, so that what came before has been heard.
func selecting(name, text string, steps ...[]call) scenario {
	first := []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", "noecho", "print", text+"\r\nthe very END", "cat") + `}`},
		{actor, tm("format") + " until END", `{"session_id":"session#1","block_id":"block#1"}`},
	}
	last := []call{
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#1","args":{"data":"\u001b[?1000l\u001b[?1049l\u001b[H\u001b[2Jthe very LAST\r"}}`},
		{actor, tm("format") + " until LAST", `{"session_id":"session#1","block_id":"block#1"}`},
		mouse("press", "", 9, 0), mouse("motion", "", 12, 0), mouse("release", "", 12, 0),
		{observer, "events.block until LAST", `{"names":["selection_copied","url_clicked"]}`},
	}
	return scenario{name, slices.Concat(first, slices.Concat(steps...), last)}
}

// prints has the block print something, and waits until it shows until.
func prints(data, until string) []call {
	return []call{
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#1","args":{"data":` + jsonString(data+"\r") + `}}`},
		{actor, tm("format") + " until " + until, `{"session_id":"session#1","block_id":"block#1"}`},
	}
}

// drags is the mouse at some cells, one after the other: p presses, m
// moves, r releases, each followed by the column and the row, as "p 0,0 r 4,0".
func drags(mods, path string) []call {
	var out []call
	f := strings.Fields(path)
	for i := 0; i < len(f); i += 2 {
		x, y, _ := strings.Cut(f[i+1], ",")
		col, _ := strconv.Atoi(x)
		row, _ := strconv.Atoi(y)
		out = append(out, mouse(map[string]string{"p": "press", "m": "motion", "r": "release"}[f[i]], mods, col, row))
	}
	return out
}

// wordText is text with words, paths, blank lines, blanks at the ends of lines
// and a word that wraps, on the first seven of a block's ten rows.
var wordText = "foo bar-baz  /usr/lib qux.go:12 \"in q\"\r\n\r\nwrap" + strings.Repeat("x", 45) + " tail\r\n   indented  line   \r\n\x1b[44mblue  \x1b[m\r\nlast (one) [two]"

// wideText is text of wide characters, one of them wrapped for want of a cell,
// of characters made of several, and of none.
var wideText = "日本語 テスト abc\r\n" + strings.Repeat("a", 39) + "漢字 z\r\ne\u0301a 👩\u200d👩\u200d👧 b\r\n가나다\r\nx"

func init() {
	many := ""
	for i := range 30 {
		many += fmt.Sprintf("line %d\r\n", i)
	}
	of := func(method, args string) []call {
		return []call{{actor, tm(method), `{"session_id":"session#1","block_id":"block#1","args":` + args + `}`}}
	}
	eventScenarios = append(eventScenarios,
		selecting("selections of words and lines", wordText,
			drags("", "p 1,0 r 1,0 p 1,0 r 1,0"),
			drags("", "p 8,0 r 8,0 p 8,0 r 8,0 p 8,0 r 8,0 p 8,0 r 8,0"),
			drags("", "p 15,0 r 15,0 p 15,0 m 24,0 r 24,0"),
			drags("", "p 5,0 r 5,0 p 5,0 r 24,0"),
			drags("", "p 25,0 r 25,0 p 25,0 m 5,0 r 5,0"),
			drags("", "p 2,0 r 2,0 p 3,0 r 3,0"),
			drags("", "p 2,1 r 2,1 p 2,1 r 2,1 p 2,1 r 2,1"),
			drags("", "p 9,2 r 9,2 p 9,2 r 9,2 p 9,2 r 9,2"),
			drags("", "p 3,3 r 3,3 p 3,3 r 3,3"),
			drags("", "p 30,4 r 30,4 p 30,4 r 30,4 p 30,4 r 30,4"),
			drags("", "p 5,4 r 5,4 p 5,4 r 5,4 p 5,4 m 5,6 r 5,6"),
			drags("", "p 1,6 r 1,6 p 1,6 r 1,6 p 1,6 r 1,3"),
			drags("", "p 1,5 m 20,5 r 20,5"), drags("", "p 30,0 m 20,4 r 20,4"), drags("", "p 0,0 m 39,6 r 39,6")),
		selecting("selections past the edges", wordText,
			drags("", "p 5,3 m 60,3 r 60,3"), drags("", "p 5,3 m -4,3 r -4,3"), drags("", "p 5,3 m 5,-2 r 5,-2"), drags("", "p 5,3 m 5,40 r 5,40"),
			drags("", "p 5,3 m -1,-1 r 100,100"), drags("", "p 39,2 r 45,2"), drags("", "p 39,2 m 45,2 r 45,2"), drags("", "p 0,0 r -5,0"), drags("", "p 0,0 m -5,0 r -5,0"),
			drags("", "p 0,0 m -5,0 m 3,0 r 3,0"), drags("", "p 4,0 m 70,0 r 4,0"), drags("", "p 90,0 m 3,0 r 3,0"), drags("", "p 90,0 r 90,0"), drags("", "p -3,2 r -3,2"), drags("", "p 90,2 m 90,2 r 90,2"),
			drags("", "p -2,-2 m 3,0 r 3,0"), drags("", "p 5,40 r 2,5"), drags("", "p 90,4 r 90,4 p 90,4 r 90,4"),
			drags("", "p 1,0 p 4,4 r 9,4"), drags("", "p 6,4 m 9,4 p 1,0 r 3,0")),
		selecting("selections of wide characters", wideText,
			drags("", "p 0,0 m 1,0 r 1,0"), drags("", "p 0,0 r 1,0"), drags("", "p 1,0 r 2,0"), drags("", "p 3,0 m 0,0 r 0,0"), drags("", "p 5,0 m 8,0 r 8,0"), drags("", "p 7,0 m 7,0 r 7,0"),
			drags("", "p 1,0 r 1,0 p 1,0 r 1,0"), drags("", "p 8,0 r 8,0 p 8,0 r 8,0 p 8,0 r 8,0"),
			drags("", "p 36,1 m 1,2 r 1,2"), drags("", "p 39,1 m 0,2 r 0,2"), drags("", "p 37,1 r 39,1"), drags("", "p 1,2 r 37,1"), drags("", "p 3,2 r 3,2 p 3,2 r 3,2"),
			drags("", "p 0,3 m 9,3 r 9,3"), drags("", "p 4,3 r 5,3"), drags("", "p 0,4 m 0,5 r 0,5"), drags("", "p 5,4 r 2,4")),
		selecting("selections with keys held", wordText,
			drags("alt", "p 4,0 m 9,3 r 9,3"), drags("alt", "p 4,0 r 9,3"), drags("shift", "p 4,0 m 9,3 r 9,3"), drags("ctrl", "p 4,0 m 9,3 r 9,3"), drags("super", "p 4,0 m 9,3 r 9,3"),
			drags("", "p 4,0"), drags("alt", "m 9,3"), drags("", "r 9,3"), drags("alt", "p 4,2 m 9,3 r 9,3"), drags("alt", "p 9,4 m 4,2"), drags("", "r 4,2"),
			drags("", "p 4,0 m 9,0 r 9,0"), drags("shift", "p 20,0 r 20,0"), drags("alt", "p 1,3 r 1,3 p 1,3 m 9,4 r 9,4")),
		selecting("selections with lines above the screen", many,
			drags("", "p 3,2 m 3,-1 m 3,-1 m 3,-6 r 3,-6"), drags("", "p 3,8 m 3,12 m 3,12 r 3,12"), drags("", "p 1,0 r 1,0 p 1,0 r 1,0 p 1,0 r 1,0"), drags("", "p 0,0 m 39,9 r 39,9")),
		selecting("selections while the program prints", many,
			drags("", "p 0,0 m 5,0"), prints("\x1b[HONE   \x1b[10;1H", "ONE"), drags("", "r 5,0"),
			drags("", "p 0,1 m 5,1"), prints("\n\nTWO", "TWO"), drags("", "r 5,1"),
			drags("", "p 0,2"), prints("\n\nTHREE", "THREE"), drags("", "r 0,2"),
			drags("", "p 0,3"), prints("\n\nFOUR", "FOUR"), drags("", "r 5,3"),
			drags("", "p 0,1"), prints("\n\nFIVE", "FIVE"), drags("", "m 5,1 r 5,1"),
			drags("", "p 0,5 m 3,6"), prints(strings.Repeat("six\r\n", 12)+"SIX", "SIX"), drags("", "r 3,6"),
			drags("", "p 1,2 r 1,2 p 1,2"), prints("\x1b[3;1Hchanged\x1b[10;1H", "changed"), drags("", "r 1,2"),
			drags("", "p 1,4 r 1,4 p 1,4"), prints("\n\nSEVEN", "SEVEN"), drags("", "r 1,4"),
			drags("", "p 0,1 m 3,2"), prints("\x1b[H\x1b[2JEIGHT\r\nmore words here", "EIGHT"), drags("", "r 3,2"),
			drags("", "p 0,0 m 3,1"), prints("\x1b[?1000hNINE", "NINE"), drags("", "r 3,1"), drags("shift", "p 0,0 m 4,0"), prints("\x1b[?1000lTEN", "TEN"), drags("", "r 4,0"),
			drags("", "p 0,0 m 3,1"), prints("\x1b[?1049h\x1b[HELEVEN on another screen", "ELEVEN"), drags("", "r 3,1"),
			drags("", "p 0,0 m 3,0"), prints("\x1b[?1049lTWELVE", "TWELVE"), drags("", "r 3,0")),
		selecting("selections while the terminal changes", wordText,
			drags("", "p 0,0 m 6,0"), of("resize", `{"columns":30,"rows":8}`), drags("", "r 6,0"),
			drags("", "p 0,0 m 6,2"), of("resize", `{"columns":40,"rows":10}`), drags("", "r 6,2"),
			drags("", "p 9,0"), of("resize", `{"columns":40,"rows":5}`), drags("", "r 2,1"),
			drags("", "p 0,0 m 6,0"), of("clear", `{}`), drags("", "r 6,0"),
			prints("\x1b[Hsome words again", "again"), drags("", "p 0,0 m 6,0"), of("reset", `{}`), drags("", "r 6,0"),
			prints("some words again", "again"), drags("", "p 0,0"), of("reset", `{}`), drags("", "m 6,0 r 6,0")),
	)
	for n := range 3 {
		name, r := fmt.Sprintf("selections at random %d", n), rand.New(rand.NewPCG(uint64(310+selectionSeed()), uint64(n)))
		var steps [][]call
		for range 60 {
			cell := func() string { return fmt.Sprintf(" %d,%d ", r.IntN(44)-2, r.IntN(13)-1) }
			at := " " + fmt.Sprint(r.IntN(40)) + "," + fmt.Sprint(r.IntN(10)) + " "
			path := strings.Repeat("p"+at+"r"+at, []int{0, 0, 0, 1, 2}[r.IntN(5)]) + "p" + at
			for range r.IntN(3) {
				path += "m" + cell()
			}
			steps = append(steps, drags([]string{"", "", "", "shift", "alt", "ctrl"}[r.IntN(6)], path+"r"+[]string{cell(), at}[r.IntN(2)]))
		}
		eventScenarios = append(eventScenarios, selecting(name, []string{wordText, wideText, many}[n], steps...))
	}
}

// selectionSeed is added to the seed of the random selections, to try others by hand.
func selectionSeed() int {
	n, _ := strconv.Atoi(os.Getenv("GOREX_TEST_SELECTION_SEED"))
	return n
}
