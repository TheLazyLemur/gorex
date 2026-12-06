//go:build darwin || freebsd || linux

package rex

import (
	"path/filepath"
	"testing"
)

// tailscaleCases are rex server tailscale's commands while built-in
// Tailscale is off, and the command lines they refuse (story 83).
func tailscaleCases() []cliCase {
	return []cliCase{
		{args: []string{"server", "tailscale", "login"}},
		{args: []string{"server", "tailscale", "login", "--json"}},
		{args: []string{"server", "tailscale", "rename", "studio"}},
		{args: []string{"server", "tailscale", "rename"}},
		{args: []string{"server", "tailscale", "pair"}},
		{args: []string{"server", "tailscale", "pair", "--json"}},
		{args: []string{"server", "tailscale", "off"}},
		{args: []string{"server", "tailscale", "off", "--json"}},
		{args: []string{"server", "tailscale", "logout"}},
		{args: []string{"server", "tailscale", "logout", "--json"}},
		{args: []string{"server", "tailscale", "on", "--advertise-tag", "tag:rex"}},
		{args: []string{"server", "tailscale", "on", "x"}},
		{args: []string{"server", "tailscale", "on", "--auth-key-file", "<dir>/none"}},
		{args: []string{"server", "status"}, shape: true},
	}
}

func init() {
	cliRuns = append(cliRuns, struct {
		name  string
		cases func() []cliCase
	}{"tailscale", tailscaleCases})
}

// TestTailscaleCLILikeRex checks rex server tailscale's commands while
// built-in Tailscale starts, through Rex's CLI and GoRex's, against a
// throwaway Rex and a GoRex server each signing in with the tests'
// Headscale.
func TestTailscaleCLILikeRex(t *testing.T) {
	// given
	// ... a key of Headscale's, and for each CLI a throwaway Rex, then a GoRex server, with Headscale their control server
	testHome(t)
	_, key := headscaleKey(t, "gorex-test")
	gorexCLIBin(t)
	cases := func() []cliCase {
		return []cliCase{
			{args: []string{"server", "tailscale", "on", "--auth-key-file", "<dir>/authkey", "--hostname", nodeName("gxl"), "--control-url", headscaleURL}, files: map[string]string{"authkey": key + "\n"}},
			{args: []string{"server", "tailscale", "rename", "bad_name"}},
			{args: []string{"server", "tailscale", "pair"}},
			{args: []string{"server", "tailscale", "off", "--json"}},
		}
	}
	rexServer := func(t *testing.T) (string, *Client) {
		sock := filepath.Join(startRex(t, "--tailscale-control-url", headscaleURL), "server.sock")
		c, err := dialSocket(sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return sock, c
	}
	gorexServer := func(t *testing.T) (string, *Client) {
		dir := testDir(t)
		o := DefaultOptions(dir)
		o.Tailscale.ControlURL = headscaleURL
		c, _ := serveWith(t, o)
		t.Cleanup(func() { c.Shutdown() })
		return socketIn(dir), c
	}

	// when
	// ... each CLI runs the command lines against each server
	// then
	// ... each ends the same
	differCLI(t, rexServer, cases)
	differCLI(t, gorexServer, cases)
}
