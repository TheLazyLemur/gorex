//go:build darwin || freebsd || linux || windows

package rex

// startedCases are unit 2.4's cases of server start, status, logs and
// stop, each CLI starting and stopping a server of its own kind, whose
// state and log go below <dir>/st; and of server run's flags it refuses.
// What each server says of itself, as its version and its log, is its
// own, so those cases compare how they end alone.
var startedCases = []cliCase{
	// No server yet.
	{args: []string{"server", "status"}},
	{args: []string{"server", "stop"}},
	{args: []string{"server", "logs"}},
	{args: []string{"server", "logs", "--state-dir", "<dir>/st"}},
	{args: []string{"server", "stop", "--discard", "--state-dir", "<dir>/st"}},

	// Bad command lines, which start nothing.
	{args: []string{"server", "logs", "-n", "0"}},
	{args: []string{"server", "logs", "--all", "-n", "2"}},
	{args: []string{"server", "logs", "x"}},
	{args: []string{"server", "stop", "x"}},
	{args: []string{"server", "status", "x"}},
	{args: []string{"server", "start", "x"}},
	{args: []string{"server", "start", "--elevated", "--extra-listen", "127.0.0.1:0", "--allow-anonymous"}},
	{args: []string{"server", "start", "--elevated", "--tailscale"}},
	{args: []string{"server", "start", "--elevated"}},
	{args: []string{"server", "start", "--max-sessions", "x"}},
	{args: []string{"server", "start", "--socket-mode", "0777"}},
	{args: []string{"server", "start", "--socket-mode", "x"}},
	{args: []string{"server", "start", "--log-format", "bad"}},
	{args: []string{"server", "start", "--log-level", "bad"}},
	{args: []string{"server", "start", "--log-max-size", "bad"}},
	{args: []string{"server", "start", "--log-max-size", "5PiB"}},
	{args: []string{"server", "run", "x"}},
	{args: []string{"server", "run", "--log-format", "bad"}},
	{args: []string{"server", "run", "--log-level", "bad"}},
	{args: []string{"server", "run", "--socket-mode", "0777"}},
	{args: []string{"server", "run", "--log-max-size", "bad"}},
	{args: []string{"server", "run", "--max-panes", "x"}},
	// Extra listeners: TCP ones only with --allow-anonymous (phase 6).
	{args: []string{"server", "run", "--extra-listen", "127.0.0.1:0"}},
	{args: []string{"server", "run", "--extra-listen", "bogus", "--allow-anonymous"}},
	{args: []string{"server", "run", "--extra-listen", "127.0.0.1", "--allow-anonymous"}},
	{args: []string{"server", "run", "--extra-listen", "ssh://x"}},
	{args: []string{"server", "run", "--extra-listen", "tcp://127.0.0.1:0", "--allow-anonymous"}},
	{args: []string{"server", "start", "--extra-listen", "http://127.0.0.1:0"}},
	{args: []string{"server", "run", "--extra-listen", "http://127.0.0.1:0/x", "--allow-anonymous"}},
	// User information, a query or a fragment, which Rex refuses.
	{args: []string{"server", "run", "--extra-listen", "unix://u@/x.sock"}},
	{args: []string{"server", "run", "--extra-listen", "unix:///x.sock?a"}},
	{args: []string{"server", "run", "--extra-listen", "unix:///x.sock#f"}},
	{args: []string{"server", "run", "--extra-listen", "unix://host/x.sock"}},
	{args: []string{"server", "run", "--extra-listen", "http://u@127.0.0.1:0", "--allow-anonymous"}},
	{args: []string{"server", "run", "--extra-listen", "http://:@127.0.0.1:0", "--allow-anonymous"}},
	{args: []string{"server", "run", "--extra-listen", "http://127.0.0.1:0?x", "--allow-anonymous"}},
	{args: []string{"server", "run", "--listen", "unix://u@/x.sock"}},
	// A TCP --listen, refused as the extra ones are, but without
	// --allow-anonymous once the command line is read.
	{args: []string{"server", "run", "--listen", "127.0.0.1:0"}},
	{args: []string{"server", "run", "--listen", "http://127.0.0.1:0"}},
	{args: []string{"server", "run", "--listen", "127.0.0.1", "--allow-anonymous"}},
	{args: []string{"server", "run", "--listen", "http://127.0.0.1:0/x", "--allow-anonymous"}},
	{args: []string{"server", "run", "--listen", "tcp://127.0.0.1:0", "--allow-anonymous"}},
	{args: []string{"server", "run", "--listen", "ssh://x"}},
	{args: []string{"server", "run", "--listen", "unix://"}},
	// A tailnet --listen, named as Rex names it, its socket's path cleaned.
	{args: []string{"server", "run", "--listen", "tailnet://:07297"}},
	{args: []string{"server", "run", "--listen", "tailnet-serve:///x//y/../z%20.sock"}},

	// A server each CLI starts.
	{args: []string{"server", "start", "--state-dir", "<dir>/st", "--socket-mode", "0660", "--log-max-size", "1MiB"}},
	{args: []string{"server", "start", "--state-dir", "<dir>/st"}},
	{args: []string{"server", "start", "--env", "FOO=1", "--env", "BAR"}},
	{args: []string{"server", "start", "--json"}, exitOnly: true},
	{args: []string{"server", "status"}, exitOnly: true},
	{args: []string{"server", "logs", "-n", "1", "--state-dir", "<dir>/st"}, exitOnly: true},
	{args: []string{"server", "logs", "--all", "--state-dir", "<dir>/st"}, exitOnly: true},
	{args: []string{"api", "call", "session.create", `{"label":"kept"}`}},
	{args: []string{"server", "stop", "--if-idle"}},
	{args: []string{"ls"}},
	{args: []string{"server", "stop", "--state-dir", "<dir>/st"}},
	{args: []string{"server", "stop"}},
	{args: []string{"server", "status"}},

	// Its saved sessions, then none.
	{args: []string{"server", "stop", "--discard", "--state-dir", "<dir>/st"}},
	{args: []string{"server", "stop", "--discard", "--state-dir", "<dir>/st"}},

	// Started again with none to restore and none to save.
	{args: []string{"server", "start", "--state-dir", "<dir>/st", "--restore=false"}},
	{args: []string{"ls"}},
	{args: []string{"api", "call", "session.create", `{"label":"lost"}`}},
	{args: []string{"server", "stop", "--discard", "--state-dir", "<dir>/st"}},
	{args: []string{"server", "start", "--state-dir", "<dir>/st"}},
	{args: []string{"ls"}},
	{args: []string{"server", "stop", "--if-idle"}},
	{args: []string{"server", "logs", "-n", "1", "--follow", "--state-dir", "<dir>/st"}, exitOnly: true},
}
