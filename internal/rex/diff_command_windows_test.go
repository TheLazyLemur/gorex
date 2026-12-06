package rex

// commandItself checks, against Rex, that a Windows block's command starts
// itself, not through the block's shell, whatever shell or interactive
// asks: its process is the command, with no shell above it, so the
// shell's startup files are not read, as in Rex.
var commandItself = func() scenario {
	block := func(more string) string {
		return `{"block":{"flavor":"com.superlogical.terminal.shell","options":{"login":false,"command":` + standinJSON("sleep", "600") + more + `}}}`
	}
	return scenario{"a command starts itself on Windows", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + block("") + `}`},
		{actor, tm("process") + " until standin", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + block(`,"shell":"cmd.exe","interactive":true`) + `}`},
		{actor, tm("process") + " until standin", `{"session_id":"session#1","block_id":"block#2"}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + block(`,"shell":"powershell.exe"`) + `}`},
		{actor, tm("process") + " until standin", `{"session_id":"session#1","block_id":"block#3"}`},
	}}
}()

func init() { scenarios = append(scenarios, commandItself) }
