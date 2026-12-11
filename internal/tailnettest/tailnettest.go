//go:build darwin || freebsd || linux || windows

// Package tailnettest signs tests' Tailscale nodes in with the tests' own
// control server: a Headscale container, gorex-headscale, published on
// 127.0.0.1 alone, with a DERP of its own and no internet, never
// Tailscale's, its MagicDNS names under gorex-test.ts.net, as Rex's command
// line reaches only names under ts.net through a server's node. A test
// that needs it is skipped while it is not running; tools/headscale.sh
// starts it.
package tailnettest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/tsnet"
)

// ControlURL is the tests' Headscale.
const ControlURL = "http://127.0.0.1:18080"

// home is HOME as the test binary started, before tests change it:
// podman finds its machine through the account's own home.
var home = os.Getenv("HOME")

// Key returns a new auth key of Headscale's user user, and keeps the
// nodes this process and a throwaway Rex it starts sign in on loopback:
// through Headscale's DERP over HTTP, with no UDP socket and no port
// mapping. Built-in Tailscale sends no logs.
func Key(t testing.TB, user string) string {
	t.Helper()
	Reachable(t)
	// A test host with no podman, such as a container beside Headscale,
	// is handed its keys.
	if key := os.Getenv("GOREX_TEST_AUTHKEY_" + strings.ToUpper(strings.ReplaceAll(user, "-", "_"))); key != "" {
		return key
	}
	fields := strings.Fields(string(headscale(t, "preauthkeys", "create", "--user", strconv.FormatUint(userID(t, user), 10), "--reusable", "--ephemeral", "--expiration", "1h")))
	key := fields[len(fields)-1]
	if !strings.HasPrefix(key, "hskey-auth-") {
		t.Fatalf("Headscale gave no auth key: %q", fields)
	}
	return key
}

// Reachable skips the test when Headscale is not running, and sets the
// process's Tailscale knobs as Key says.
func Reachable(t testing.TB) {
	t.Helper()
	hc := &http.Client{Timeout: 2 * time.Second}
	res, err := hc.Get(ControlURL + "/health")
	if err != nil {
		t.Skipf("no Headscale at %s: %v", ControlURL, err)
	}
	res.Body.Close()
	// Once: setting a knob again races with the nodes of earlier tests
	// reading it.
	knobs.Do(func() {
		for _, k := range []string{"TS_DEBUG_ALWAYS_USE_DERP", "TS_DEBUG_USE_DERP_HTTP", "TS_DISABLE_PORTMAPPER", "TS_NO_LOGS_NO_SUPPORT"} {
			// For the whole test process, whose knobs were read as it started,
			// and a throwaway Rex it starts: tests that run in parallel cannot
			// set it for themselves alone.
			envknob.Setenv(k, "true")
		}
	})
}

var knobs sync.Once

// Register signs in, as user, the node whose sign-in link is authURL, as
// a person who opened the link would.
func Register(t testing.TB, user, authURL string) {
	t.Helper()
	headscale(t, "auth", "register", "--auth-id", path.Base(authURL), "--user", user)
}

// userID is the ID of Headscale's user user, made first if need be.
func userID(t testing.TB, user string) uint64 {
	t.Helper()
	var users []struct {
		ID   uint64 `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(headscale(t, "users", "list", "-o", "json"), &users); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(users, func(u struct {
		ID   uint64 `json:"id"`
		Name string `json:"name"`
	}) bool {
		return u.Name == user
	})
	if i < 0 {
		headscale(t, "users", "create", user)
		t.Fatalf("made Headscale's user %s: run the test again", user)
	}
	return users[i].ID
}

func headscale(t testing.TB, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("podman", append([]string{"exec", "gorex-headscale", "headscale"}, args...)...)
	cmd.Env = append(os.Environ(), "HOME="+home)
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("headscale %s: %v", strings.Join(args, " "), err)
	}
	return out
}

// Name is a name of the test's own for a node: Headscale keeps nodes a
// while after their tests.
func Name(prefix string) string {
	b := make([]byte, 3)
	rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// Device is a device of user's on the tests' tailnet, signed in, its
// state in dir, closed as the test ends.
func Device(t testing.TB, user, dir string) *tsnet.Server {
	t.Helper()
	key := Key(t, user)
	ts := &tsnet.Server{Dir: dir, Hostname: Name("gxc"), ControlURL: ControlURL, AuthKey: key, Ephemeral: true, Logf: func(string, ...any) {}, UserLogf: t.Logf}
	t.Cleanup(func() { ts.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := ts.Up(ctx); err != nil {
		t.Fatal(err)
	}
	return ts
}

// SelfSigned is a certificate of the test's own for name, for
// rex.TailnetCertificate.
func SelfSigned(name string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// Expire ends the sign-in of the node whose MagicDNS name is dnsName, as
// its key's expiry would: the node has to sign in again.
func Expire(t testing.TB, dnsName string) {
	t.Helper()
	name, _, _ := strings.Cut(dnsName, ".")
	headscale(t, "nodes", "expire", "--identifier", nodeID(t, name), "--force")
}

// Forget deletes the node called name, signed in through a browser's
// link, which Headscale would keep: as the test ends, when it has one.
func Forget(t testing.TB, name string) {
	t.Helper()
	t.Cleanup(func() {
		if id := nodeID(t, name); id != "" {
			headscale(t, "nodes", "delete", "--identifier", id, "--force")
		}
	})
}

// nodeID is the ID of the node called name, empty when there is none.
func nodeID(t testing.TB, name string) string {
	t.Helper()
	var nodes []struct {
		ID        uint64 `json:"id"`
		GivenName string `json:"given_name"`
	}
	if err := json.Unmarshal(headscale(t, "nodes", "list", "-o", "json"), &nodes); err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.GivenName == name {
			return strconv.FormatUint(n.ID, 10)
		}
	}
	return ""
}
