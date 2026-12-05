//go:build !darwin

package main

import "errors"

// systemQuickLook is macOS's alone: elsewhere Quick Look is left out, as the
// parity spec's Platforms says.
func systemQuickLook([]string) error { return errors.New("Quick Look is macOS's alone") }
