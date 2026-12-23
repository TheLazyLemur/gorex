package rexlua

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	lua "github.com/yuin/gopher-lua"
)

// extensions uses what Rex adds to Lua 5.1 as globals: bit, utf8,
// table.move, table.pack and table.unpack, string.pack, string.unpack,
// string.packsize and buffer. Rex's "Where Each Function Works" table has
// them working everywhere Lua runs.
const extensions = `
assert(bit.band(bit.rshift(0x12abcd, 16), 0xff) == 0x12)
assert(bit.bnot(0) == -1)
assert(utf8.len("h\195\169llo") == 5)
assert(table.move({1, 2, 3}, 1, 3, 2)[4] == 3)
assert(table.pack(1, nil).n == 2)
assert(table.unpack == unpack)
assert(string.unpack("<I2", ("<I2"):pack(258)) == 258)
assert(string.packsize("I4") == 4)
assert(buffer.fromstring("ab"):len() == 2)
`

func TestExtensionsWorkWhereLuaRuns(t *testing.T) {
	t.Run("config file", func(t *testing.T) {
		// given
		// ... a configuration file that uses them as it loads
		path := filepath.Join(t.TempDir(), "init.lua")
		if err := os.WriteFile(path, []byte(extensions), 0o600); err != nil {
			t.Fatal(err)
		}

		// when
		// ... it loads
		c := LoadConfig(path, nil, nil)
		defer c.Close()

		// then
		// ... it ends without a failure
		if c.Failed || len(c.Diagnostics) > 0 {
			t.Fatalf("failed %v, diagnostics %+v", c.Failed, c.Diagnostics)
		}
	})
	t.Run("script", func(t *testing.T) {
		// given
		// ... a script that uses them
		s := NewScript(ScriptOptions{Source: []byte(extensions), Name: "-e", Host: benchHost{}, Err: io.Discard})
		defer s.Close()

		// when
		// ... it runs
		_, err := s.Run()

		// then
		// ... it ends without an error
		if err != nil {
			t.Fatal(err)
		}
	})
	t.Run("client script", func(t *testing.T) {
		// given
		// ... a client's script that uses them
		scripts := []Source{{Name: "client.lua", Source: extensions}}

		// when
		// ... it loads
		c, err := LoadScripts(scripts, benchHost{}, nil)

		// then
		// ... it loads
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	})
}

// TestClientScriptsLackGlobalsRexRemoved pins what Rex 1.1.0-preview.3 gave a
// client script, found by listing its globals: no channel and no _printregs,
// which a script run by the CLI keeps.
func TestClientScriptsLackGlobalsRexRemoved(t *testing.T) {
	// given
	// ... a client's script that fails if either global is there
	scripts := []Source{{Name: "client.lua", Source: `assert(channel == nil and _printregs == nil, tostring(type(channel)) .. " " .. type(_printregs))`}}

	// when
	// ... it loads
	c, err := LoadScripts(scripts, benchHost{}, nil)

	// then
	// ... it loads, as it does in Rex
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// TestLibrariesPrintWhatRexPrinted runs the probe scripts of testdata/libs,
// each line of which prints what one call gave, and compares the text with
// what Rex 1.1.0-preview.3 printed for the same script (the .out files):
// bit, utf8, Lua 5.2's table.move, table.pack and table.unpack,
// string.pack, string.unpack, string.packsize and buffer, with the errors
// of arguments out of range, Lua 5.3's own pack tests (tpack), and
// rex.json.null with decode's keep_null, the constants 0 and -0.0 of
// one function (negzero), what rex.profile.start and rex.profile.stop
// give and raise, weak tables (__mode) after collectgarbage, and what a
// coroutine's yield gives when resumed with fewer or more values than it
// takes, and where it cannot yield (coroutine, which preview.2 printed). Run again against a later Rex
// to refresh the .out files.
func TestLibrariesPrintWhatRexPrinted(t *testing.T) {
	for _, name := range []string{"bit", "utf8", "table", "jsonnull", "pack", "tpack", "buffer", "negzero", "profile", "weak", "coroutine"} {
		t.Run(name, func(t *testing.T) {
			// given
			// ... a probe script and what Rex printed for it
			src, err := os.ReadFile("testdata/libs/" + name + ".lua")
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile("testdata/libs/" + name + ".out")
			if err != nil {
				t.Fatal(err)
			}
			s := NewScript(ScriptOptions{Source: src, Name: name + ".lua", Host: benchHost{}, Err: io.Discard})
			defer s.Close()
			var out strings.Builder
			s.L.SetGlobal("print", s.L.NewFunction(func(L *lua.LState) int {
				for i := 1; i <= L.GetTop(); i++ {
					if i > 1 {
						out.WriteByte('\t')
					}
					out.WriteString(L.ToStringMeta(L.Get(i)).String())
				}
				out.WriteByte('\n')
				return 0
			}))

			// when
			// ... the script runs
			_, err = s.Run()

			// then
			// ... it prints what Rex printed, line for line
			if err != nil {
				t.Fatal(err)
			}
			got, wantLines := strings.Split(out.String(), "\n"), strings.Split(string(want), "\n")
			for i := range max(len(got), len(wantLines)) {
				g, w := "<missing>", "<missing>"
				if i < len(got) {
					g = got[i]
				}
				if i < len(wantLines) {
					w = wantLines[i]
				}
				if g != w {
					t.Errorf("line %d:\n got  %q\n want %q", i+1, g, w)
				}
			}
		})
	}
}

// Go's collector runs beside a script, so it can take a weak list's
// entries while the list is being encoded.
func TestWeakListEncodesNoNulls(t *testing.T) {
	// given
	// ... a script that encodes weak lists whose entries nothing else holds,
	// and a collector that never rests
	s := NewScript(ScriptOptions{Source: []byte(`
for _ = 1, 2000 do
  local t = setmetatable({}, {__mode = "v"})
  for i = 1, 300 do t[i] = {i} end
  local s = rex.json.encode(t)
  assert(not s:find("null", 1, true), s)
end`), Name: "weak.lua", Host: benchHost{}, Err: io.Discard})
	defer s.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			default:
				runtime.GC()
			}
		}
	}()

	// when
	// ... it runs
	_, err := s.Run()

	// then
	// ... no entry that went was written as null
	if err != nil {
		t.Fatal(err)
	}
}
