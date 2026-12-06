//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"testing"
)

// TestOnboardingRestart checks that a restart keeps an onboarding block
// on the step it was on.
func TestOnboardingRestart(t *testing.T) {
	// given
	// ... a window of an onboarding block moved to the migrate step
	dir := testDir(t)
	c, done := serve(t, dir)
	var sess struct {
		ID string `json:"session_id"`
	}
	if err := c.Call("session.create", map[string]any{}, &sess); err != nil {
		t.Fatal(err)
	}
	var win struct {
		BlockIDs []string `json:"block_ids"`
	}
	attached := c.Call("session.attach", map[string]any{"session_id": sess.ID}, nil)
	opened := c.Call("session.new_window", map[string]any{"session_id": sess.ID, "layout": map[string]any{"block": map[string]any{"flavor": OnboardingFlavor}}}, &win)
	if attached != nil || opened != nil {
		c.Shutdown()
		t.Fatal(attached, opened)
	}
	step := func(method string, args any) (onboardingState, error) {
		var out json.RawMessage
		err := c.Call(OnboardingCreator+"."+method, map[string]any{"session_id": sess.ID, "block_id": win.BlockIDs[0], "args": args}, &out)
		var st onboardingState
		json.Unmarshal(out, &st)
		return st, err
	}
	if _, err := step("set_step", map[string]any{"step": "migrate"}); err != nil {
		c.Shutdown()
		t.Fatal(err)
	}

	// when
	// ... the server stops and starts again
	c.Shutdown()
	stopErr := <-done
	c, _ = serve(t, dir)
	defer c.Shutdown()
	attachErr := c.Call("session.attach", map[string]any{"session_id": sess.ID}, nil)
	st, stateErr := step("state", map[string]any{})

	// then
	// ... the block is on the migrate step still
	if stopErr != nil || attachErr != nil || stateErr != nil || st.Step != "migrate" {
		t.Errorf("stop %v, attach %v, state %+v %v", stopErr, attachErr, st, stateErr)
	}
}
