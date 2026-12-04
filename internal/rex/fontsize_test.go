package rex

import (
	"errors"
	"testing"
)

// TestFontSize checks GoRex's own block.set_font_size: the size is the
// block's, shown in the view, taken by a block split from it, kept across
// a restart and cleared by 0, and a size out of range or a block in no
// window fails with Rex's codes.
func TestFontSize(t *testing.T) {
	// given
	// ... a session with a window of one block, attached
	dir := testDir(t)
	c, done := serve(t, dir)
	var sess struct {
		ID string `json:"session_id"`
	}
	if err := c.Call("session.create", map[string]any{}, &sess); err != nil {
		t.Fatal(err)
	}
	call := func(method string, params map[string]any, out any) error {
		params["session_id"] = sess.ID
		return c.Call(method, params, out)
	}
	var w struct {
		BlockIDs []string `json:"block_ids"`
	}
	attached := call("session.attach", map[string]any{}, nil)
	opened := call("session.new_window", map[string]any{"layout": shellBlock()}, &w)
	if attached != nil || opened != nil {
		c.Shutdown()
		t.Fatal(attached, opened)
	}
	first := w.BlockIDs[0]
	sizes := func() map[string]float64 {
		t.Helper()
		var v SessionView
		if err := call("session.view", map[string]any{}, &v); err != nil {
			t.Fatal(err)
		}
		out := map[string]float64{}
		for _, b := range v.Windows[0].Layers[0].Blocks {
			out[string(b.BlockID)] = b.FontSize
		}
		return out
	}
	code := func(err error) string {
		var ae *APIError
		errors.As(err, &ae)
		if ae == nil {
			return ""
		}
		return ae.Code
	}

	// when
	// ... the block is sized, split, the server restarted, the new block
	// cleared, and sizes out of range and a block in no window are asked for
	setErr := call("block.set_font_size", map[string]any{"block_id": first, "size": 15}, nil)
	var sp struct {
		BlockIDs []string `json:"block_ids"`
	}
	splitErr := call("session.new_split", map[string]any{"anchor_id": first, "direction": "horizontal", "side": "after", "layout": shellBlock()}, &sp)
	second := sp.BlockIDs[0]
	split := sizes()
	c.Shutdown()
	stopErr := <-done
	c, _ = serve(t, dir)
	defer c.Shutdown()
	attachErr := call("session.attach", map[string]any{}, nil)
	clearErr := call("block.set_font_size", map[string]any{"block_id": second, "size": 0}, nil)
	got := sizes()
	small := code(call("block.set_font_size", map[string]any{"block_id": first, "size": 5}, nil))
	large := code(call("block.set_font_size", map[string]any{"block_id": first, "size": 73}, nil))
	missing := code(call("block.set_font_size", map[string]any{"block_id": "block:nope", "size": 12}, nil))

	// then
	// ... the first block keeps 15 through the split and the restart, the
	// second is back to the clients' setting, and the bad calls fail
	if setErr != nil || splitErr != nil || stopErr != nil || attachErr != nil || clearErr != nil {
		t.Fatalf("calls failed: %v %v %v %v %v", setErr, splitErr, stopErr, attachErr, clearErr)
	}
	if split[second] != 15 || got[first] != 15 || got[second] != 0 || small != CodeBadRequest || large != CodeBadRequest || missing != CodeNotFound {
		t.Errorf("sizes %v after the split, %v at the end, errors %q %q %q", split, got, small, large, missing)
	}
}
