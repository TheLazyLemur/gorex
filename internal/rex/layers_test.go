//go:build darwin || freebsd || linux || windows

package rex

import (
	"reflect"
	"testing"
)

// TestLayersRestart checks that a restart keeps a window's floating
// layers: their IDs, bounds, state and blocks, the blocks running again.
func TestLayersRestart(t *testing.T) {
	// given
	// ... a window with a floating layer, minimized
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
	var layer struct {
		LayerID  string   `json:"layer_id"`
		BlockIDs []string `json:"block_ids"`
	}
	attached := call("session.attach", map[string]any{}, nil)
	opened := call("session.new_window", map[string]any{"layout": shellBlock()}, nil)
	added := call("session.new_layer", map[string]any{"bounds": []float64{0.1, 0.2, 0.5, 0.4}, "layout": shellBlock()}, &layer)
	minimized := call("session.set_layer_state", map[string]any{"layer_id": layer.LayerID, "state": "minimized"}, nil)
	if attached != nil || opened != nil || added != nil || minimized != nil {
		c.Shutdown()
		t.Fatal(attached, opened, added, minimized)
	}

	// when
	// ... the server stops and starts again
	c.Shutdown()
	stopErr := <-done
	c, _ = serve(t, dir)
	defer c.Shutdown()
	var v SessionView
	attachErr := call("session.attach", map[string]any{}, nil)
	viewErr := call("session.view", map[string]any{}, &v)

	// then
	// ... the window has the same floating layer, its block running again
	if stopErr != nil || attachErr != nil || viewErr != nil || len(v.Windows) != 1 || len(v.Windows[0].Layers) != 2 {
		t.Fatalf("%v %v %v %+v", stopErr, attachErr, viewErr, v)
	}
	l := v.Windows[0].Layers[1]
	want := LayerView{LayerID: ID(layer.LayerID), Kind: "floating", Bounds: [4]float64{0.1, 0.2, 0.5, 0.4}, State: "minimized",
		Layout: &ViewNode{Rect: [4]float64{0.1, 0.2, 0.5, 0.4}, BlockID: ID(layer.BlockIDs[0])}}
	l.Blocks = nil
	if !reflect.DeepEqual(l, want) {
		t.Errorf("layer %+v, want %+v", l, want)
	}
	var p map[string]any
	if err := call(TerminalCreator+".process", map[string]any{"block_id": layer.BlockIDs[0]}, &p); err != nil {
		t.Errorf("the floating block did not start again: %v", err)
	}
}
