//go:build darwin || linux

package rex

// serverScenarios are the differential test's scenarios of the server's
// own methods.
var serverScenarios = []scenario{
	{"whoami and config_reload", []call{
		{actor, "server.whoami", `{}`},
		{stranger, "server.whoami", `{}`},
		{actor, "server.config_reload", `{}`},
		{stranger, "server.config_reload", `{"extra":true}`},
	}},
}

// three is a layout of three blocks, more than a window of the limits
// scenario holds.
var three = `{"split":{"direction":"horizontal","before":` + sh + `,"after":{"split":{"direction":"vertical","before":` + sh + `,"after":` + sh + `}}}}`

// shellBlockArgs are session.new_block's arguments for a block like sh's.
const shellBlockArgs = `{"session_id":"session#1","flavor":"com.superlogical.terminal.shell","options":{"shell":"none","command":["/bin/sh","-c","sleep 600"],"cwd":"/tmp"}}`

// limitsScenario runs into each of Rex's limits, lowered to 2 sessions,
// 4 blocks, 2 windows a session and 2 blocks a window.
var limitsScenario = scenario{"limits", []call{
	{actor, "session.create", `{"label":"two"}`},
	{actor, "session.create", `{"label":"three"}`},
	// blocks 1 to 3 start, then close: a window holds 2
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + three + `}`},
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
	{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#4","direction":"horizontal","side":"after","layout":` + sh + `}`},
	{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#4","direction":"horizontal","side":"after","layout":` + sh + `}`},
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
	{actor, "session.new_block", shellBlockArgs},
	{actor, "session.new_block", shellBlockArgs},
	{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#7","direction":"horizontal","side":"after","layout":` + sh + `}`},
	{actor, "session.move_block", `{"session_id":"session#1","block_id":"block#9","anchor_block_id":"block#4"}`},
	{actor, "session.move_block", `{"session_id":"session#1","block_id":"block#7","anchor_block_id":"block#4"}`},
	{actor, "session.view", `{"session_id":"session#1"}`},
	{actor, "session.attach", `{"session_id":"session#2"}`},
	{actor, "session.destroy", `{"session_id":"session#2"}`},
	{actor, "session.create", `{"initial_windows":[{"layout":` + sh + `},{"layout":` + sh + `},{"layout":` + sh + `}]}`},
	{actor, "session.create", `{"initial_windows":[{"layout":` + three + `}]}`},
	{actor, "session.create", `{"initial_windows":[{"layout":` + sh + `}]}`},
	{actor, "session.list", `{}`},
}}
