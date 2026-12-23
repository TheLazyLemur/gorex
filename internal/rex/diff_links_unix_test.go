//go:build darwin || freebsd || linux

package rex

import "testing"

// junctions are Windows's alone.
func junctions(*testing.T, string) []string { return nil }
