package lua

import (
	"strings"
	"testing"
)

// TestDeepChunks loads chunks of each way to nest, 5,000 levels deep, which
// Rex 1.1.0-preview.2 takes unless its registers run out, and far deeper,
// which would fill the stack and end the process.
func TestDeepChunks(t *testing.T) {
	const registers = "too many local variables"
	for _, c := range []struct{ name, start, open, middle, close, end, want string }{
		{"not", "return ", "not ", "true", "", "", ""},
		{"minus", "return ", "- ", "x", "", "", ""},
		{"length", "return ", "#", "x", "", "", ""},
		{"parentheses", "return ", "(1+", "x", ")", "", ""},
		{"table", "return ", "{", "", "}", "", registers},
		{"table key", "return ", "{[", "1", "]=1}", "", registers},
		{"function", "return ", "function() return ", "1", " end", "", ""},
		{"local function", "", "local function f() ", "", " end", "", ""},
		{"named function", "", "function a.b() ", "", " end", "", ""},
		{"do", "", "do ", "", " end", "", ""},
		{"while", "", "while x do ", "", " end", "", ""},
		{"repeat", "", "repeat ", "", " until x", "", ""},
		{"if", "", "if x then ", "", " end", "", ""},
		{"else", "", "if x then else ", "", " end", "", ""},
		{"elseif", "if x then ", "elseif x then ", "", "", "end", ""},
		{"for", "", "for i=1,2 do ", "", " end", "", registers},
		{"for in", "", "for i in x do ", "", " end", "", registers},
		{"sum", "return x", "+x", "", "", "", ""},
		{"power", "return x", "^x", "", "", "", registers},
		{"concatenation", "return x", "..x", "", "", "", registers},
		{"and", "return x", " and x", "", "", "", ""},
		{"or", "return x", " or x", "", "", "", ""},
		{"condition", "if x", " and x", "", "", " then end", ""},
		{"comparison", "return x", " == x", "", "", "", ""},
		{"call", "return x", "()", "", "", "", ""},
		{"argument", "return ", "x(", "", ")", "", registers},
		{"method", "return x", ":m()", "", "", "", ""},
		{"field", "return x", ".b", "", "", "", ""},
		{"index", "return ", "x[", "1", "]", "", registers},
		{"assignment", "x", ".b", "", "", " = 1", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			// given
			// ... a chunk 5,000 levels deep and one of 150,000
			L := NewState()
			defer L.Close()
			nested := func(n int) *strings.Reader {
				return strings.NewReader(c.start + strings.Repeat(c.open, n) + c.middle + strings.Repeat(c.close, n) + c.end)
			}

			// when
			// ... each is loaded
			_, taken := L.Load(nested(5_000), "deep")
			_, refused := L.Load(nested(150_000), "deeper")

			// then
			// ... the first loads or runs out of registers, the second is refused
			if got := errText(taken); (got == "") != (c.want == "") || !strings.Contains(got, c.want) {
				t.Errorf("5,000 levels: %q, not %q", got, c.want)
			}
			if got := errText(refused); !strings.Contains(got, "too many syntax levels") {
				t.Errorf("150,000 levels: %q", got)
			}
		})
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
