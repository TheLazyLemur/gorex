package rex

import (
	"context"
	"net"

	"github.com/Microsoft/go-winio"
)

// dialPath connects to the server's named pipe at path.
func dialPath(ctx context.Context, path string) (net.Conn, error) {
	return winio.DialPipeContext(ctx, path)
}
