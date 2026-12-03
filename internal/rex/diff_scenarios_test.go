//go:build darwin || linux

package rex

// scenarios are the differential test's: one for each behaviour Rex's
// guide leaves open, and one for each family of session methods. Each
// starts after the prologue, with session#1 made and both the actor and
// the observer attached to it.
var scenarios = []scenario{
	{"swap in an inactive window", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.swap_blocks", `{"session_id":"session#1","block_id":"block#1","other_block_id":"block#2"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.swap_blocks", `{"session_id":"session#1","block_id":"block#3","other_block_id":"block#2"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	{"focus_direction ties", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#2","direction":"vertical","side":"after","layout":` + sh + `}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"right"}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#3"}`},
		{actor, "session.focus_block", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"right"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"up"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left"}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"left","wrap":true}`},
		{actor, "session.focus_direction", `{"session_id":"session#1","direction":"down","wrap":true}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	{"focus by order and history", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.focus_next_pane", `{"session_id":"session#1"}`},
		{actor, "session.focus_previous_window", `{"session_id":"session#1"}`},
		{actor, "session.focus_next_pane", `{"session_id":"session#1"}`},
		{actor, "session.focus_next_pane", `{"session_id":"session#1","wrap":true}`},
		{actor, "session.focus_previous_pane", `{"session_id":"session#1"}`},
		{actor, "session.focus_previous_pane", `{"session_id":"session#1","wrap":true}`},
		{actor, "session.focus_next_window", `{"session_id":"session#1"}`},
		{actor, "session.focus_next_window", `{"session_id":"session#1"}`},
		{actor, "session.focus_next_window", `{"session_id":"session#1","wrap":true}`},
		{actor, "focus_history.reverse", `{"session_id":"session#1"}`},
		{actor, "focus_history.reverse", `{"session_id":"session#1","cursor":1}`},
		{actor, "focus_history.reverse", `{"session_id":"session#1","not_window_id":"window#1"}`},
		{actor, "focus_history.reverse", `{}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
	}},
	{"sessions and labels", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.set_label", `{"session_id":"session#1","label":"renamed"}`},
		{actor, "session.set_block_label", `{"session_id":"session#1","block_id":"block#1","label":"tests"}`},
		{actor, "session.set_block_label", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.view", `{"session_id":"session#1"}`},
		{actor, "session.list_blocks", `{"session_id":"session#1"}`},
		{actor, "session.set_window_label", `{"session_id":"session#1","window_id":"window#1","label":""}`},
		{actor, "session.create", `{"label":"second"}`},
		{actor, "session.create", `{"label":"second"}`},
		{actor, "session.move", `{"session_id":"session#2","before_session_id":"session#1"}`},
		{actor, "session.attach", `{"session_id":"session#2"}`},
		{actor, "session.move", `{"session_id":"session#2","before_session_id":"session#1"}`},
		{actor, "session.list", `{}`},
		{actor, "session.destroy", `{"session_id":"session#2"}`},
		{actor, "session.list", `{}`},
	}},
}
