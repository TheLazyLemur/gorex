//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestFontSizeGone checks that GoRex sizes no block's text, as Rex's
// server does not: block.set_font_size is no method, and a session saved
// when GoRex had it, its blocks' sizes with it, still restores.
func TestFontSizeGone(t *testing.T) {
	// given
	// ... a session with a window of one block, saved with a size for its
	// block as GoRex saved them, the server stopped
	dir := testDir(t)
	c, done := serve(t, dir)
	var sess struct {
		ID string `json:"session_id"`
	}
	var w struct {
		BlockIDs []string `json:"block_ids"`
	}
	created := c.Call("session.create", map[string]any{}, &sess)
	attached := c.Call("session.attach", map[string]any{"session_id": sess.ID}, nil)
	opened := c.Call("session.new_window", map[string]any{"session_id": sess.ID, "layout": shellBlock()}, &w)
	c.Shutdown()
	stopped := <-done
	if created != nil || attached != nil || opened != nil || stopped != nil {
		t.Fatal(created, attached, opened, stopped)
	}
	path := filepath.Join(dir, "state.json")
	var st map[string]any
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	if err != nil {
		t.Fatal(err)
	}
	st["sessions"].([]any)[0].(map[string]any)["font_sizes"] = map[string]any{w.BlockIDs[0]: 15}
	if b, err = json.Marshal(st); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}

	// when
	// ... the server starts again and the block's text is sized
	c, _ = serve(t, dir)
	defer c.Shutdown()
	attachErr := c.Call("session.attach", map[string]any{"session_id": sess.ID}, nil)
	var v SessionView
	viewErr := c.Call("session.view", map[string]any{"session_id": sess.ID}, &v)
	sizeErr := c.Call("block.set_font_size", map[string]any{"session_id": sess.ID, "block_id": w.BlockIDs[0], "size": 15}, nil)

	// then
	// ... the session is back with its block, and there is no such method
	var ae *APIError
	errors.As(sizeErr, &ae)
	if attachErr != nil || viewErr != nil || len(v.Windows) != 1 || string(v.Windows[0].Layers[0].Blocks[0].BlockID) != w.BlockIDs[0] || ae == nil || ae.Code != CodeMethodNotFound {
		t.Errorf("attach %v, view %v with %+v, sizing %v", attachErr, viewErr, v.Windows, sizeErr)
	}
}
