//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// hostsCases are phase 6's rex hosts, rex home and rex -S cases, run
// against a server that listens on a loopback TCP address, <tcp>,
// besides its socket. Each follows that server as its home, by REX_HOME,
// but for home set and unset, which keep home.json in the case's own home.
// No endpoint names a machine: each is the test's server, a socket no
// server has or a loopback port nothing listens on. The socket is not in
// the server's directory, whose path is each server's own, so that the
// hosts' tables line up alike.
func hostsCases() []cliCase {
	home := func() []string { return []string{"REX_HOME=<endpoint>", "HOME=<dir>"} }
	c := func(args ...string) cliCase { return cliCase{args: args, env: home} }
	// away follows a home no server listens at.
	away := func(args ...string) cliCase {
		return cliCase{args: args, env: func() []string {
			return []string{"REX_HOME=" + noSuchHome, "HOME=<dir>"}
		}}
	}
	// own is a home of the case's own, where home.json is kept.
	own := func(args ...string) cliCase {
		return cliCase{args: args, env: func() []string { return []string{"HOME=<dir>"} }}
	}
	// share has rex forward share run through the server reached over
	// TCP, until interrupted, each server listening on a free port.
	ports := regexp.MustCompile(`(127\.0\.0\.1|localhost):\d{5}\b`)
	share := func(setup func(*testing.T, *Client), args ...string) cliCase {
		cc := c(append([]string{"-S", "http://<tcp>", "forward", "share"}, args...)...)
		cc.setup, cc.interrupted, cc.until = setup, true, ":"
		cc.prose = func(out string) string { return ports.ReplaceAllString(out, "${1}:<port>") }
		return cc
	}
	session := func(t *testing.T, c *Client) { catSession(t, c, "w") }
	// anyOrder sorts the attempts at each of a host's endpoints, which
	// Rex's CLI tries at once and tells as each ends.
	anyOrder := func(out string) string {
		lines := strings.Split(out, "\n")
		for i, l := range lines {
			if e, attempts, ok := strings.Cut(l, ": "); ok && strings.HasPrefix(e, "  ") {
				each := strings.Split(attempts, "; ")
				slices.Sort(each)
				lines[i] = e + ": " + strings.Join(each, "; ")
			}
		}
		return strings.Join(lines, "\n")
	}
	return []cliCase{
		c("hosts"),
		c("hosts", "list", "--json"),
		c("hosts", "add", "studio", "<tcp>"),
		c("hosts", "add", "u", noSuchHome, "--icon", "star"),
		c("hosts", "add", "STUDIO", "127.0.0.1:1"),
		c("hosts", "add"),
		c("hosts", "add", "v"),
		c("hosts", "add", "v", "bad endpoint"),
		c("hosts", "add", "v", "ws://127.0.0.1:1"),
		c("hosts", "add", "w", "127.0.0.1:1", "127.0.0.1:2"),
		c("hosts"),
		c("hosts", "list"),
		c("hosts", "list", "--json"),
		c("hosts", "check"),
		c("hosts", "check", "--json"),
		c("hosts", "check", "STUDIO"),
		c("hosts", "check", "nope"),
		c("hosts", "edit", "studio", "--label", "s2"),
		c("hosts", "edit", "nope", "--icon", "x"),
		c("hosts", "edit", "s2"),
		c("hosts", "edit", "s2", "--endpoint", "127.0.0.1:3", "--endpoint", "<tcp>"),
		c("hosts", "edit", "s2", "--label", "U"),
		c("hosts", "edit", "u", "--icon", ""),
		c("hosts", "list", "--json"),
		c("-S", "s2", "whoami", "--json"),
		c("-S", "S2", "ls"),
		c("-S", "w", "ls", "--timeout", "2s"),
		c("-S", "u", "ls"),
		c("-S", "<tcp>", "whoami"),
		c("-S", "http://<tcp>", "ls"),
		c("-S", "ws://<tcp>", "ls"),
		// A URL is checked before it is tried: its scheme in any case, no
		// query or fragment, a host, and no userinfo in the request.
		c("-S", "HTTPS://gorex-test.invalid", "ls"),
		c("-S", "https://gorex-test.invalid?x=1", "ls"),
		c("-S", "https://gorex-test.invalid#f", "ls"),
		c("-S", "https://", "ls"),
		c("-S", "https://u@gorex-test.invalid", "ls"),
		// A URL with no port is tried at Rex's port too.
		c("hosts", "add", "noport", "https://gorex-test.invalid"),
		{args: []string{"-S", "noport", "ls"}, env: home, prose: anyOrder},
		c("hosts", "remove", "noport"),
		// A server or proxy that answers the upgrade with an error is
		// told by its status and the reason it gives.
		c("-S", "http://"+refusing(), "ls"),
		c("-S", refusing(), "ls"),
		c("-S", "http://"+proxy(), "ls"),
		c("-S", "http://"+teapot(), "ls"),
		c("hosts", "add", "refuser", "http://"+teapot(), "http://"+proxy(), "http://"+refusing()),
		c("-S", "refuser", "ls"),
		c("hosts", "check", "refuser", "--json"),
		c("hosts", "remove", "refuser"),
		c("hosts", "remove", "s2"),
		c("hosts", "remove", "nope"),
		c("hosts", "remove"),
		c("hosts", "list"),
		c("home"),
		c("home", "--json"),
		c("home", "set", "<endpoint>"),
		c("home", "unset"),
		c("home", "extra"),
		own("home", "set", noSuchHome),
		own("home", "set"),
		own("home", "set", "<endpoint>"),
		own("home", "set", "<tcp>", "--label", "tcp"),
		own("home"),
		own("hosts"),
		own("home", "unset"),
		own("home", "unset"),
		// A home never reached: changes are held for it.
		away("hosts"),
		away("hosts", "add", "later", "127.0.0.1:13"),
		away("hosts", "add", "later2", "127.0.0.1:14", "--icon", "x"),
		away("hosts"),
		away("hosts", "--json"),
		away("hosts", "edit", "later", "--endpoint", "127.0.0.1:15"),
		away("hosts", "remove", "later2"),
		away("hosts", "--json"),
		away("home"),
		away("home", "--json"),
		// Listening on every interface, a forward is shown at the server's
		// host as the CLI reached it.
		share(session, "--bind", "*", "9"),
		share(nil, "--bind", "*", "http://localhost:9/x"),
		share(nil, "9"),
		// rex cp names a known host by its label before a colon, as -S
		// does; the helper's own -S names another server.
		c("hosts", "add", "cphost", "<tcp>"),
		{args: []string{"-S", "cphost", "cp", "<dir>/f", "cphost:<dir>/g"}, env: home, files: map[string]string{"f": "f\n"}, setup: session},
		c("-S", "cphost", "cp", "cphost:<dir>/g", ":<dir>/f", "<dir>/x"),
		c("cp", "<dir>/f", "cphost:<dir>/h"),
		c("cp", "<dir>/f", "nohost:<dir>/h"),
	}
}

// httpAnswering is the loopback address of a server that answers every
// request with status and body, one for each, kept until the tests end.
var httpAnswering = func() func(status int, body string) string {
	var mu sync.Mutex
	servers := map[string]string{}
	return func(status int, body string) string {
		mu.Lock()
		defer mu.Unlock()
		key := fmt.Sprint(status, body)
		if addr, ok := servers[key]; ok {
			return addr
		}
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			io.WriteString(w, body)
		}))
		addr := strings.TrimPrefix(s.URL, "http://")
		testAddrs.Store(addr, true)
		servers[key] = addr
		return addr
	}
}()

// refusing is the address of a server that refuses every connection as
// a tailnet listener refuses a caller who is not the host's owner.
func refusing() string {
	return httpAnswering(http.StatusForbidden, `{"error":"alice@example.com may not use this server: only its Tailscale owner may, unless it lets in tailnet members"}`+"\n")
}

// proxy is the address of a proxy whose server does not answer it.
func proxy() string { return httpAnswering(http.StatusBadGateway, "") }

// teapot is the address of a server that is no Rex server.
func teapot() string { return httpAnswering(http.StatusTeapot, "short and stout\n") }

// TestCLIDifferentialHosts runs hostsCases through Rex's CLI and GoRex's
// against a throwaway Rex and a GoRex server, each listening on a
// loopback TCP address too, and compares how each ends and what each
// prints.
func TestCLIDifferentialHosts(t *testing.T) {
	testHome(t)
	gorexCLIBin(t)
	t.Run("rex", func(t *testing.T) {
		t.Parallel()
		// given
		// ... a throwaway Rex listening on a loopback address too, for each CLI
		server := func(t *testing.T) (string, *Client) {
			sock := socketIn(startRex(t, "--extra-listen", "127.0.0.1:0", "--allow-anonymous"))
			c, err := dialSocket(sock)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			return sock, c
		}

		// when
		// ... each command line runs through each CLI
		// then
		// ... each ends the same
		differCLI(t, server, hostsCases)
	})
	t.Run("gorex", func(t *testing.T) {
		t.Parallel()
		// given
		// ... a GoRex server listening on a loopback address too, for each CLI
		server := func(t *testing.T) (string, *Client) {
			dir := testDir(t)
			o := DefaultOptions(dir)
			l, err := ParseListen("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			o.Extra = []Listen{l}
			c, _ := serveWith(t, o)
			t.Cleanup(func() { c.Shutdown() })
			return socketIn(dir), c
		}

		// when
		// ... each command line runs through each CLI
		// then
		// ... each ends the same
		differCLI(t, server, hostsCases)
	})
}

// TestHostsHeldForHome checks that a host added while the home is away
// is held on this machine and sent once rex hosts reaches the home, as
// Rex's are.
func TestHostsHeldForHome(t *testing.T) {
	// given
	// ... a host added while no server listens at the home's socket
	testHome(t)
	dir := testDir(t)
	sock := socketIn(dir)
	env := []string{"REX_HOME=" + Endpoint(sock), "HOME=" + dir}
	gorexCLI(t, sock, env, "", "hosts", "add", "later", "127.0.0.1:13")

	// when
	// ... the home's server starts and rex hosts lists the hosts
	c, _ := serveAt(t, dir)
	defer c.Shutdown()
	stdout, stderr, err := gorexCLI(t, sock, env, "", "hosts")
	var kept hostsListOut
	listErr := c.Call("hosts.list", map[string]any{}, &kept)

	// then
	// ... the home keeps the host, which is no longer held
	if err != nil || listErr != nil || !slices.Equal(strings.Fields(stdout), []string{"LABEL", "ENDPOINTS", "FROM", "SOURCE", "later", "127.0.0.1:13", filepath.Base(sock), "stored"}) || len(kept.Hosts) != 1 || kept.Hosts[0].Label != "later" {
		t.Errorf("rex hosts: %v %q %q; the home keeps %s (%v)", err, stdout, stderr, indent(kept.Hosts), listErr)
	}
}

// TestRexCLIGuardHosts checks that the guard lets a CLI follow only a
// test's server as its home, and be pointed by -S only at a loopback
// address a test's server listens on or at a label, which only a test's
// home resolves.
func TestRexCLIGuardHosts(t *testing.T) {
	// given
	// ... a socket in a directory the test made, and a loopback address a test server listens on
	dir := testDir(t)
	testAddrs.Store("127.0.0.1:65001", true)
	home := []string{"REX_HOME=unix://" + filepath.Join(dir, "server.sock")}

	// when
	// ... the guard judges homes and -S values
	homes := []bool{testHomeEndpoint("unix://" + filepath.Join(dir, "server.sock")), testHomeEndpoint("unix://" + liveRexSocket()), testHomeEndpoint("127.0.0.1:7297"), testHomeEndpoint("127.0.0.1:65001")}
	servers := []bool{testServerArg("studio", home), testServerArg("studio", nil), testServerArg("studio.example", home), testServerArg("127.0.0.1:65001", nil), testServerArg("http://127.0.0.1:65001", nil), testServerArg("127.0.0.1:7297", home)}

	// then
	// ... it lets through the test's own and nothing else
	if !slices.Equal(homes, []bool{true, false, false, true}) || !slices.Equal(servers, []bool{true, false, false, true, true, false}) {
		t.Errorf("homes %v, servers %v", homes, servers)
	}
}
