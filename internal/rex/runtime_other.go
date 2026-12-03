//go:build !darwin

package rex

// writeRuntime writes nothing: where Rex's CLI looks for a local server's
// runtime file off macOS, and what start_id holds there, is unverified.
// shortcut: rex server stop finds no GoRex server on Linux or Windows; write Rex's runtime file there once its location and start_id are checked against a Rex on each.
func writeRuntime(sock, instance string) (remove func()) { return func() {} }
