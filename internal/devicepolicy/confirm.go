package devicepolicy

import (
	"slices"
	"time"
)

// Confirmed reads the policy and, when off names something that read
// turns off, reads it again after wait. It gives the second read and
// what both reads turn off, as Rex's running server acts only on what
// two reads a second apart agree on, so that a policy caught while it
// is being written turns nothing off.
func Confirmed(read func() *Policy, wait time.Duration, off func(*Policy) []string) (*Policy, []string) {
	first := off(read())
	if len(first) == 0 {
		return nil, nil
	}
	time.Sleep(wait)
	p := read()
	var both []string
	for _, name := range off(p) {
		if slices.Contains(first, name) {
			both = append(both, name)
		}
	}
	return p, both
}
