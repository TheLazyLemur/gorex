//go:build darwin || linux

package rex

// scenarios are the differential test's: one for each behaviour Rex's
// guide leaves open, and one for each family of session methods. Each
// starts after the prologue, with session#1 made and both the actor and
// the observer attached to it.
var scenarios = []scenario{
	{"sessions and labels", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "session.set_label", `{"session_id":"session#1","label":"renamed"}`},
		{actor, "session.set_block_label", `{"session_id":"session#1","block_id":"block#1","label":"tests"}`},
		{actor, "session.set_block_label", `{"session_id":"session#1","block_id":"block#1"}`},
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
