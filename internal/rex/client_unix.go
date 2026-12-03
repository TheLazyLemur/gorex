//go:build !windows

package rex

import (
	"context"
	"net"
)

// dialServer connects to the server's Unix socket.
func dialServer(ctx context.Context) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", SocketPath())
}
