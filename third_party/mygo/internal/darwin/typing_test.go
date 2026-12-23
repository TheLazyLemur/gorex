//go:build darwin

package darwin

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"testing"

	"github.com/ebitengine/purego"
	"github.com/egoist/mygo/internal/platform"
)

// AppKit makes windows on the main thread alone, which init runs on.
func init() { runtime.LockOSThread() }

var onMain = make(chan func())

func TestMain(m *testing.M) {
	load()
	code := make(chan int)
	go func() { code <- m.Run() }()
	for {
		select {
		case fn := <-onMain:
			fn()
		case c := <-code:
			os.Exit(c)
		}
	}
}

// typed is what a window's content got of the keys typed.
type typed struct {
	platform.WindowHandler
	got []string
}

func (h *typed) SurfaceEvent(ev platform.SurfaceEvent) bool {
	switch ev.Kind {
	case platform.KeyPressed:
		h.got = append(h.got, fmt.Sprintf("key %d", ev.Key))
	case platform.TextInput:
		h.got = append(h.got, map[bool]string{false: "types ", true: "text "}[ev.Alone]+ev.Text)
	case platform.TextComposition:
		h.got = append(h.got, "composes "+ev.Text)
	}
	return true
}

// key is a key of the U.S. layout, by its virtual key code, and the
// modifiers held.
type key struct {
	code  uint16
	flags uint
}

const (
	option  = 1<<19 | 0x20 // the left Option key
	control = 1 << 18
)

// TestKeysThroughInputMethod types keys through AppKit's own handling of
// dead keys, in a window that never shows, and checks which keys and which
// text reach the content: a key the composition took no part of is still a
// key, and Option as Alt starts no accent.
func TestKeysThroughInputMethod(t *testing.T) {
	optE, a, x, space, enter, up := key{0x0E, option}, key{0x00, 0}, key{0x07, 0}, key{0x31, 0}, key{0x24, 0}, key{0x7E, 1<<23 | 1<<21}
	for _, c := range []struct {
		name string
		alt  bool
		keys []key
		want []string
	}{
		{"a letter", false, []key{a}, []string{"key 50", "types a"}},
		{"Option types a character", false, []key{{0x01, option}}, []string{"key 68", "types ß"}},
		{"an accent", false, []key{optE, a}, []string{"key 54", "composes ´", "composes ", "text á"}},
		{"an accent x takes none of", false, []key{optE, x}, []string{"key 54", "composes ´", "composes ", "text ´", "key 73", "types x"}},
		{"an accent and space", false, []key{optE, space}, []string{"key 54", "composes ´", "composes ", "text ´"}},
		{"an accent and Enter", false, []key{optE, enter}, []string{"key 54", "composes ´", "composes ", "text ´", "key 1"}},
		{"an accent and Up", false, []key{optE, up}, []string{"key 54", "composes ´", "composes ", "text ´", "key 14"}},
		{"Option as Alt", true, []key{optE, a}, []string{"key 54", "key 50", "types a"}},
		{"an accent and Control-C", false, []key{optE, {0x08, control}, a}, []string{"key 54", "composes ´", "composes ", "text ´", "key 52", "key 50", "types a"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			// given
			// ... a window whose content takes text, Option as it says
			h := &typed{}
			done := make(chan struct{})
			layout := true

			// when
			// ... the keys are typed
			onMain <- func() {
				defer close(done)
				withPool(func() {
					s := typingWindow(h)
					s.input = platform.TextInputState{Active: true, LeftAlt: c.alt, RightAlt: c.alt}
					layout = keyboardLayoutSelected()
					for _, k := range c.keys {
						s.press(k)
					}
				})
			}
			<-done
			if !layout {
				t.Skip("an input method is selected, not a keyboard layout")
			}

			// then
			// ... the content got what they type
			if !slices.Equal(h.got, c.want) {
				t.Errorf("got %q, want %q", h.got, c.want)
			}
		})
	}
}

// TestCompositionStaysBehind moves the keyboard to another element taking
// text, as from pane to pane, in the middle of an accent, and checks that
// the next key is a key of its own there.
func TestCompositionStaysBehind(t *testing.T) {
	// given
	// ... an accent begun in one element
	h := &typed{}
	done := make(chan struct{})
	layout := true

	// when
	// ... another element has the keyboard and a is typed
	onMain <- func() {
		defer close(done)
		withPool(func() {
			s := typingWindow(h)
			s.input = platform.TextInputState{Active: true, Target: 1}
			layout = keyboardLayoutSelected()
			s.press(key{0x0E, option})
			s.SetTextInput(platform.TextInputState{Active: true, Target: 2})
			s.press(key{0x00, 0})
		})
	}
	<-done
	if !layout {
		t.Skip("an input method is selected, not a keyboard layout")
	}

	// then
	// ... it reads a, not á
	if want := []string{"key 54", "composes ´", "key 50", "types a"}; !slices.Equal(h.got, want) {
		t.Errorf("got %q, want %q", h.got, want)
	}
}

// typingWindow is the surface of a window that never shows, whose input
// h takes.
func typingWindow(h *typed) *surface {
	if theBackend == nil {
		theBackend = New()
		registerClasses()
		theBackend.app = send(class("NSApplication"), "sharedApplication")
		send(theBackend.app, "setActivationPolicy:", nsApplicationActivationPolicyProhibited)
	}
	rect := NSRect{Size: NSSize{300, 200}}
	w := &window{b: theBackend, h: h}
	w.win = msgInitWindow(send(class("NSWindow"), "alloc"), sel("initWithContentRect:styleMask:backing:defer:"), rect, 1, 2, false)
	w.createSurface(rect)
	send(w.win, "setContentView:", uintptr(w.surface.view))
	send(w.win, "makeFirstResponder:", uintptr(w.surface.view))
	send(send(w.surface.view, "inputContext"), "activate")
	return w.surface
}

// press presses a key in the surface, as the keyboard's driver tells it.
func (s *surface) press(k key) {
	create, _ := purego.Dlsym(libCG, "CGEventCreateKeyboardEvent")
	setFlags, _ := purego.Dlsym(libCG, "CGEventSetFlags")
	ev, _, _ := purego.SyscallN(create, 0, uintptr(k.code), 1)
	purego.SyscallN(setFlags, ev, uintptr(k.flags))
	send(s.view, "keyDown:", uintptr(send(class("NSEvent"), "eventWithCGEvent:", ev)))
	cfRelease(ev)
}
