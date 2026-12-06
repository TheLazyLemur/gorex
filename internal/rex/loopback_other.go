//go:build darwin || freebsd || windows

package rex

import "net"

// loopbackUID is never asked here: only Linux tells a server who opened a
// loopback connection, so a userspace tailscaled's tailnet listener is
// refused elsewhere, as Rex refuses it.
func loopbackUID(net.Conn) (int, error) {
	panic("rex: a tailnet listener through a userspace tailscaled outside Linux")
}
