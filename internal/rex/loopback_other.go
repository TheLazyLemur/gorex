//go:build darwin || freebsd || windows

package rex

import (
	"errors"
	"net"
)

// loopbackUID fails: only Linux tells a server who opened a loopback
// connection.
// shortcut: a userspace tailscaled's connections are refused here; look the socket up as lsof does if anyone runs one.
func loopbackUID(net.Conn) (int, error) {
	return 0, errors.New("GoRex cannot tell which user opened a loopback connection on this system")
}
