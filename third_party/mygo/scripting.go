package mygo

import "github.com/egoist/mygo/internal/platform"

// ScriptObject is an object of the app's AppleScript dictionary (macOS),
// one of the class whose Objective-C name the dictionary's cocoa class
// element gives, told apart from the others by ID.
type ScriptObject = platform.ScriptObject

// ScriptCommand is an AppleScript command the app performs (macOS).
type ScriptCommand = platform.ScriptCommand

// Scripting is how the app answers AppleScript (macOS), through the
// dictionary (an sdef among its resources) that Info.plist names in
// OSAScriptingDefinition, with NSAppleScriptEnabled: map each class of
// the dictionary to a class name of the app's and each of the
// application's elements and properties to a key, and each responds-to
// element to the method mygoHandleScriptCommand:. Leave the open and quit
// commands out of it: the app keeps handling those itself.
type Scripting = platform.Scripting

// SetScripting answers AppleScript with s (macOS; elsewhere it does
// nothing). Call it before Run.
func (a *Application) SetScripting(s Scripting) { setScripting(s) }

// HandleService performs one of the app's services (macOS; elsewhere it
// does nothing): the one whose NSMessage is message among the NSServices
// of its Info.plist, given the paths of the files sent to it, on the main
// thread. An error it returns is shown to the user. Call it before Run.
func (a *Application) HandleService(message string, fn func(files []string) error) {
	handleService(message, fn)
}
