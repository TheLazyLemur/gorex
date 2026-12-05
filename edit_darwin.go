package main

import "github.com/ebitengine/purego/objc"

// editCommand sends an edit command, as "copy" or "selectAll", to the
// view with the keyboard focus, as the Edit menu does: the window's view
// hands it to its focused element, the terminal. It runs on the main
// thread.
func editCommand(name string) {
	app := objc.ID(objc.GetClass("NSApplication")).Send(objc.RegisterName("sharedApplication"))
	app.Send(objc.RegisterName("sendAction:to:from:"), objc.RegisterName(name+":"), objc.ID(0), objc.ID(0))
}
