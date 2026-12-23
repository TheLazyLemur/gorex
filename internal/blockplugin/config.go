package blockplugin

import "fmt"

// Config is how to start a plugin.
type Config struct {
	// Command is the program and its arguments.
	Command []string
	// Env is its environment, to which Start adds REX_PLUGIN_PIPES.
	Env []string
	// Hello is the first line the plugin reads. The program runs in its
	// StateDir, and Start listens on its DataEndpoint for the plugin's data
	// connections.
	Hello Hello
	// OnMessage gets, in order and on the reading goroutine, each line the
	// plugin sends after its welcome that is not a reply: acks, block
	// actions and faults, data.closed, bye, and types this package does
	// not know. It may run before Start returns. It must not wait on the
	// plugin (Request, OpenTerminal, Shutdown, Err): only the goroutine it
	// runs on reads the plugin's answers.
	OnMessage func(Message)
	// OnStart gets the process's ID once it runs, before its welcome.
	OnStart func(pid int)
}

// RefusedError is a plugin that answered hello with a bye, for the reason
// it gave.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "the plugin refused to start: " + e.Reason }

// RevisionError is a plugin that chose an API revision the server does not
// speak.
type RevisionError struct{ Host, Plugin int }

func (e *RevisionError) Error() string {
	return fmt.Sprintf("plugin protocol version mismatch: the host speaks API revisions 0..%d and the plugin chose %d (the plugin and Rex are probably different versions, so update Rex)", e.Host, e.Plugin)
}

// ExitError is a plugin process that ended without a bye, or was killed.
type ExitError struct {
	Msg string
	// State is how the process ended, as "exit status 3".
	State string
}

func (e *ExitError) Error() string { return e.Msg + " (" + e.State + ")" }

// FloodError is a plugin that was killed for breaking the protocol too
// often.
type FloodError struct{}

func (e *FloodError) Error() string { return "the plugin broke the protocol too often" }
