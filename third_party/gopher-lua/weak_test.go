package lua

import (
	"runtime"
	"testing"
)

// retained runs a script that fills a table, which it keeps, and gives the
// bytes of heap still in use once the script has collected garbage.
func retained(t *testing.T, mode, fill string) uint64 {
	t.Helper()
	L := NewState()
	defer L.Close()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	src := `t = setmetatable({}, {__mode = "` + mode + `"})
for i = 1, 200000 do ` + fill + ` end
collectgarbage()`
	if err := L.DoString(src); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(L)
	return after.HeapAlloc - min(before.HeapAlloc, after.HeapAlloc)
}

func TestWeakTableFilledInALoopKeepsMemoryFlat(t *testing.T) {
	cases := []struct{ name, mode, fill string }{
		{"weak values by number", "v", "t[i] = {}"},
		{"weak values by string", "v", `t["k" .. i] = {}`},
		{"weak keys", "k", "t[{}] = i"},
		{"weak keys and values", "kv", "t[{}] = {}"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// given
			// ... what the same loop keeps in a table that is not weak
			strong := retained(t, "", c.fill)

			// when
			// ... the loop fills a weak table instead
			weak := retained(t, c.mode, c.fill)

			// then
			// ... the weak table keeps a small part of it
			if weak*3 > strong {
				t.Fatalf("weak table keeps %d bytes, a strong one %d", weak, strong)
			}
		})
	}
}
