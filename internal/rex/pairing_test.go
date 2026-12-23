//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestPairingNotSupported checks the five server.pairing methods as
// Rex's answer them on a server that can't pair devices, which GoRex
// never does: not_supported (400) over the socket, and the 403 of a
// local-only method over TCP. Rex 1.1.0-preview.3 on Linux was seen to
// pair wherever it could be started (Windows with administrator rights
// is the case the docs give), so this is not a differential test.
func TestPairingNotSupported(t *testing.T) {
	// given
	// ... a GoRex server that listens on loopback TCP too, and a client of each
	o := DefaultOptions(testDir(t))
	l, err := ParseListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o.Extra = []Listen{l}
	local, _ := serveWith(t, o)
	defer local.Shutdown()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	remote, err := DialApp(ctx, tcpAddress(t, local))
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	device := map[string]any{"device_id": "nodekey:" + strings.Repeat("0", 64)}

	for _, c := range []struct {
		method string
		args   map[string]any
	}{
		{"server.pairing.close", map[string]any{}},
		{"server.pairing.confirm", device},
		{"server.pairing.open", map[string]any{"name": "Studio"}},
		{"server.pairing.reject", device},
		{"server.pairing.remove", device},
	} {
		t.Run(c.method, func(t *testing.T) {
			// when
			// ... each client calls it
			localErr := local.Call(c.method, c.args, nil)
			remoteErr := remote.Call(c.method, c.args, nil)

			// then
			// ... the socket's client is told the server can't pair, and TCP's is refused
			var localAPI, remoteAPI *APIError
			if !errors.As(localErr, &localAPI) || localAPI.Code != CodeNotSupported || localAPI.Status != 400 {
				t.Errorf("over the socket: %v", localErr)
			}
			if !errors.As(remoteErr, &remoteAPI) || remoteAPI.Status != 403 {
				t.Errorf("over TCP: %v", remoteErr)
			}
		})
	}
}
