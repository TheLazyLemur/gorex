//go:build !darwin

package rex

// launch starts the app's server in the background, with what of the
// app's environment a server started so keeps.
func launch(args ...string) error { return Spawn(args...) }
