//go:build !windows

package rex

import (
	"context"
	"net"
)

// dialPath connects to the server's Unix socket at path.
func dialPath(ctx context.Context, path string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", path)
}
