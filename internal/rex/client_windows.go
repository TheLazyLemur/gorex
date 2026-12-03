package rex

import (
	"context"
	"net"

	"github.com/Microsoft/go-winio"
)

// dialServer connects to the server's named pipe.
func dialServer(ctx context.Context) (net.Conn, error) {
	return winio.DialPipeContext(ctx, SocketPath())
}
