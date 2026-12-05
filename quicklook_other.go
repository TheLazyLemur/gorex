//go:build !darwin

package main

import "errors"

// quickLook is macOS's alone: elsewhere Quick Look is left out, as the
// parity spec's Platforms says.
func quickLook([]string) error { return errors.New("Quick Look is macOS's alone") }
