//go:build !darwin

package rex

// launch starts the app's server in the background.
// shortcut: it keeps the app's environment, which Rex's Mac app avoids
// with launchd; give it Rex's start on Linux and Windows once their apps
// are tried from a shell.
func launch(args ...string) error { return Spawn(args...) }
