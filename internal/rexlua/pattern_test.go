package rexlua

import (
	gocontext "context"
	"testing"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// TestEndlessPatternEnds matches a pattern that would take for ever in one call
// of string.find: the state's context ends it.
func TestEndlessPatternEnds(t *testing.T) {
	// given
	// ... a state whose callback has a tenth of a second
	L := lua.NewState()
	defer L.Close()
	ctx, cancel := gocontext.WithTimeout(gocontext.Background(), 100*time.Millisecond)
	defer cancel()
	L.SetContext(ctx)

	// when
	// ... it matches
	began := time.Now()
	err := L.DoString(`return ("a"):rep(100000):find(("a*"):rep(30) .. "b")`)

	// then
	// ... it failed about then
	if took := time.Since(began); err == nil || took > 2*time.Second {
		t.Errorf("it ended after %v with %v", took, err)
	}
}
