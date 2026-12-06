//go:build darwin || freebsd || linux || windows

package rex

// sizeOwnerScenario is the phase-1 gap 6.1 closed: a block made without
// a size has its maker's, whom its stream's resize names, as Rex's does,
// but one made with its session, before any client attached to it.
var sizeOwnerScenario = scenario{"size owner of a block made without a size", []call{
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
	{actor, "stream.open", `{"session_id":"session#1","block_id":"block#1","until":"resize"}`},
	{observer, "stream.open", `{"session_id":"session#1","block_id":"block#1","until":"resize"}`},
	{actor, "session.new_split", `{"session_id":"session#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
	{actor, "stream.open", `{"session_id":"session#1","block_id":"block#2","until":"resize"}`},
	{actor, "session.create", `{"label":"two","initial_windows":[{"layout":` + sh + `}]}`},
	{actor, "session.attach", `{"session_id":"session#2"}`},
	{actor, "stream.open", `{"session_id":"session#2","block_id":"block#3","until":"resize"}`},
	{actor, tm("size"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
	{actor, "session.new_block", `{"session_id":"session#1","flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["/bin/sh","-c","sleep 600"]}}`},
	{actor, "stream.open", `{"session_id":"session#1","block_id":"block#4","until":"resize"}`},
}}

func init() { scenarios = append(scenarios, sizeOwnerScenario) }

// detachSizeScenario is issue 19: a client that detaches from a session
// leaves no desired size on its blocks, as on Rex.
var detachSizeScenario = scenario{"desired size of a detached client", []call{
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
	{observer, tm("resize"), `{"session_id":"session#1","block_id":"block#1","args":{"columns":33,"rows":11}}`},
	{actor, tm("resize"), `{"session_id":"session#1","block_id":"block#1","args":{"columns":50,"rows":12}}`},
	{actor, tm("size"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
	{observer, "session.detach", `{"session_id":"session#1"}`},
	{actor, tm("size"), `{"session_id":"session#1","block_id":"block#1","args":{}}`},
}}

func init() { scenarios = append(scenarios, detachSizeScenario) }
