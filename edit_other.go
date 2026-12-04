//go:build !darwin

package main

import "log"

// editCommand would send an edit command to the focused terminal.
// shortcut: off macOS mygo gives the app no way to send its views an edit
// command, so Copy from Pane and Select All in Pane do nothing there; the
// terminal's own Ctrl+Shift+C and context menu still copy. Upgrade when
// mygo's terminal or windows take one.
func editCommand(name string) { log.Printf("%s: not on this platform yet", name) }
