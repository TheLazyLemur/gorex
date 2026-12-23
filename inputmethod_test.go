package main

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

// kittyModes are the ways a program may ask for its keys: as terminals
// always sent them, and by the Kitty protocol, telling ambiguous keys
// apart, with every key an escape code, and with every flag.
var kittyModes = map[string]string{"legacy": "", "disambiguate": "\033[=1u", "report all": "\033[=8u", "every flag": "\033[=31u"}

// readBy types each step into a pane whose program asked for mode, and
// returns what the program read of each, as cat -v shows it.
func readBy(t *testing.T, a *App, tt *ui.Tester, mode string, steps []func()) []string {
	t.Helper()
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	p.term.Send([]byte(standinLine("raw", hexStep(clearScreen+mode+"READY"), "catv") + "\r"))
	waitFor(t, tt, "the program", func() bool { return strings.HasPrefix(p.term.Text(), "READY") })
	tt.Frame()
	p.term.Paste("<0>")
	for i, step := range steps {
		step()
		p.term.Paste(fmt.Sprintf("<%d>", i+1))
	}
	text := ""
	waitFor(t, tt, "the last step", func() bool {
		text = strings.ReplaceAll(p.term.Text(), "\n", "")
		return strings.Contains(text, fmt.Sprintf("<%d>", len(steps)))
	})
	var read []string
	for i := range steps {
		_, after, _ := strings.Cut(text, fmt.Sprintf("<%d>", i))
		got, _, _ := strings.Cut(after, fmt.Sprintf("<%d>", i+1))
		read = append(read, got)
	}
	return read
}

// catV is text as cat -v shows it.
func catV(text string) string {
	var b strings.Builder
	for _, c := range []byte(text) {
		if c >= 0x80 {
			b.WriteString("M-")
			c -= 0x80
		}
		if c < ' ' || c == 0x7f {
			b.WriteByte('^')
			c ^= 0x40
		}
		b.WriteByte(c)
	}
	return b.String()
}

// TestInputMethodText commits text as input methods do, by a dead key, a
// composition, or a key that types something else than its own character,
// and checks that the program reads that text, whichever way it asked for
// its keys, and never the key a US keyboard has for it.
func TestInputMethodText(t *testing.T) {
	pool := []rune("aZ09^'`~ èßñếưあ漢한。，、￥")
	for name, mode := range kittyModes {
		t.Run(name, func(t *testing.T) {
			// given
			// ... what is committed, then dictated or picked, the last ones at random
			a, tt := newTestApp(t)
			compose := func(shown, text string) func() {
				return func() {
					tt.Compose(shown, len([]rune(shown)))
					tt.Compose("", 0)
					tt.Type(text)
				}
			}
			typeKey := func(key ui.Key, text string) func() { return func() { tt.TypeKey(0, key, text) } }
			want := []string{"è", "^", "'", "日本語", "a", "。", "ế", "việt", "한글", "'", "a", "A", "😀"}
			steps := []func(){compose("`", "è"), compose("^", "^"), compose("´", "'"), compose("にほんご", "日本語"), compose("a", "a"),
				typeKey(ui.KeyPeriod, "。"), typeKey(0, "ế"), typeKey(ui.KeyV, "việt"),
				func() { compose("한", "한")(); compose("ㄱ", "글")() }, typeKey(ui.KeySpace, "'"),
				func() { tt.Insert("a") }, func() { tt.Insert("A") }, func() { tt.Insert("😀") }}
			rnd := rand.New(rand.NewSource(67))
			for range 20 {
				text := ""
				for range 1 + rnd.Intn(3) {
					text += string(pool[rnd.Intn(len(pool))])
				}
				want = append(want, text)
				steps = append(steps, compose("…", text))
			}

			// when
			// ... each is
			read := readBy(t, a, tt, mode, steps)

			// then
			// ... the program read the text, a key's release after it aside
			for i, got := range read {
				text, rest, _ := strings.Cut(got, "^[")
				if text != catV(want[i]) || rest != "" && !strings.Contains(rest, ":3u") {
					t.Errorf("committed %q, read %q", want[i], got)
				}
			}
		})
	}
}

// TestComposeCancelled gives a composition up and types a key after it,
// which the program reads as the key it is.
func TestComposeCancelled(t *testing.T) {
	// given
	// ... a composition that ends without text
	a, tt := newTestApp(t)
	cancel := func() { tt.Compose("か", 1); tt.Compose("", 0) }

	// when
	// ... a is typed after it, to a program that has every key as an escape code
	read := readBy(t, a, tt, kittyModes["report all"], []func(){cancel, func() { tt.TypeKey(0, ui.KeyA, "a") }})

	// then
	// ... it read nothing of the composition, then the key
	if !slices.Equal(read, []string{"", "^[[97u"}) {
		t.Errorf("read %q", read)
	}
}
