package rex

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

// TestTailnetOnWindowsLikeRex checks a server's tailnet listeners on
// Windows against Rex's: through a tailscaled with a TUN device it
// listens on tailnet://, as tailscaled's named pipe names no owner it
// never needs there; through one in userspace networking it refuses, as
// elsewhere outside Linux; and it refuses tailnet-serve://, as Windows
// has no Unix socket to serve on. Each tailscaled is a fake LocalAPI on
// a named pipe whose tailnet address is 127.0.0.1, never the machine's
// own.
func TestTailnetOnWindowsLikeRex(t *testing.T) {
	// given
	// ... Rex's CLI and GoRex's, a LocalAPI of a tailscaled with a TUN device and one in userspace networking, and the listeners each server is asked for
	rexBin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	testHome(t)
	bins := map[string]string{"Rex": rexBin, "GoRex": gorexCLIBin(t)}
	tailscaled := map[string]string{"tun": fakeTailscaled(t, true), "userspace": fakeTailscaled(t, false)}
	cases := []struct{ tailscaled, flags string }{
		{"tun", "--extra-listen tailnet://:0"},
		{"tun", "--extra-listen tailnet://127.0.0.1:0"},
		{"userspace", "--extra-listen tailnet://:0"},
		{"userspace", "--extra-listen tailnet://127.0.0.1:0"},
		{"tun", "--extra-listen tailnet-serve:///C:/rex.sock"},
		{"tun", "--extra-listen tailnet-serve:////localhost/C$/rex.sock"},
		{"tun", "--listen tailnet-serve:////localhost/C$/rex.sock"},
	}

	// when
	// ... each runs a server with each, for a few seconds at most, and what it says is wrong is kept
	got := map[string]string{}
	for name, bin := range bins {
		for _, c := range cases {
			dir := testDir(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, append([]string{"server", "run", "--listen", "npipe:////./pipe/" + filepath.Base(dir), "--state-dir", filepath.Join(dir, "state"), "--restore=false", "--config", filepath.Join(dir, "init.lua"), "--tailscaled-socket", tailscaled[c.tailscaled]}, strings.Fields(c.flags)...)...)
			for _, kv := range os.Environ() {
				if !strings.HasPrefix(kv, "REX_") {
					cmd.Env = append(cmd.Env, kv)
				}
			}
			out, err := cmd.CombinedOutput()
			errs := regexp.MustCompile(`(?m)^Error: .*$`).FindAllString(strings.ReplaceAll(string(out), "GoRex", "Rex"), -1)
			got[name] += fmt.Sprintf("%s %s: %v, still running %t, %q\n", c.tailscaled, c.flags, err, ctx.Err() != nil, errs)
		}
	}

	// then
	// ... GoRex's listens or refuses each as Rex's does
	if got["GoRex"] != got["Rex"] {
		t.Errorf("GoRex's server:\n%s\nRex's:\n%s", got["GoRex"], got["Rex"])
	}
}

// fakeTailscaled serves a LocalAPI on a named pipe of its own, answering
// every request with the status of a tailscaled whose tailnet address is
// 127.0.0.1, with a TUN device or in userspace networking.
func fakeTailscaled(t *testing.T, tun bool) string {
	pipe := `\\.\pipe\` + filepath.Base(testDir(t))
	ln, err := winio.ListenPipe(pipe, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"Version":"1.80.0","TUN":%t,"BackendState":"Running","TailscaleIPs":["127.0.0.1"],"Self":{"ID":"n1","HostName":"h","DNSName":"h.gorex-test.ts.net.","UserID":1,"TailscaleIPs":["127.0.0.1"],"Online":true}}`, tun)
	}))
	return pipe
}
