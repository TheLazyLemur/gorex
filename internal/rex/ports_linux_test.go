package rex

import (
	"fmt"
	"testing"
)

// TestParseProcAddr reads /proc/net/tcp's and tcp6's local addresses,
// an IPv4 address mapped into IPv6 as plain IPv4.
func TestParseProcAddr(t *testing.T) {
	// given
	// ... local addresses as the kernel writes them on a little-endian host
	in := []string{"0100007F:B8C3", "00000000000000000000000001000000:0050", "0000000000000000FFFF00000100007F:1F90"}

	// when
	// ... each is parsed
	var out []string
	for _, s := range in {
		addr, port, ok := parseProcAddr(s)
		out = append(out, fmt.Sprint(addr, " ", port, " ", ok))
	}

	// then
	// ... each is its address and port
	want := []string{"127.0.0.1 47299 true", "::1 80 true", "127.0.0.1 8080 true"}
	if fmt.Sprint(out) != fmt.Sprint(want) {
		t.Errorf("got %q, want %q", out, want)
	}
}
