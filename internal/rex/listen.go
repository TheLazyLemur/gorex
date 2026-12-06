//go:build darwin || freebsd || linux || windows

package rex

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Listen is an endpoint a server takes connections on, as rex server
// run's --listen and --extra-listen give it: a unix:// socket, or a TCP
// address, as host:port or http://host:port, whose callers it cannot
// tell apart and lets in anonymously.
type Listen struct {
	// Endpoint is the endpoint as given, and Network and Address what
	// it listens on.
	Endpoint, Network, Address string
}

// ParseListen checks an endpoint as Rex does, saying what is wrong with
// it in Rex's words; whether a TCP one may let anyone in is the caller's
// to decide.
func ParseListen(endpoint string) (Listen, error) {
	scheme, rest, hasScheme := strings.Cut(endpoint, "://")
	switch {
	case hasScheme && scheme == "unix":
		u, err := url.Parse(endpoint)
		if err != nil || u.Path == "" {
			return Listen{}, fmt.Errorf("Unix server endpoint %q must contain an absolute path", endpoint)
		}
		return Listen{endpoint, "unix", filepath.FromSlash(u.Path)}, nil
	case hasScheme && scheme == "ssh":
		return Listen{}, fmt.Errorf("listen endpoint %q is an ssh:// URL, which only a client can use. A server listens on its own socket, and clients reach it through ssh", endpoint)
	case hasScheme && scheme == "tailnet", hasScheme && scheme == "tailnet-serve":
		// shortcut: tailnet listeners come with Tailscale (story 83, unit 6.2 on).
		return Listen{}, errors.New("GoRex does not listen on a tailnet yet")
	case hasScheme && scheme != "http":
		return Listen{}, fmt.Errorf("unsupported server endpoint scheme %q", scheme)
	case hasScheme && strings.Contains(rest, "/"):
		return Listen{}, errors.New("HTTP listen endpoints must not include a path")
	case !hasScheme:
		rest = endpoint
	}
	if _, _, err := net.SplitHostPort(rest); err != nil {
		return Listen{}, fmt.Errorf("parsing TCP listen address %q: %v", rest, err)
	}
	return Listen{endpoint, "tcp", rest}, nil
}

// listenExtra listens on l, and returns how server.status lists it.
func listenExtra(l Listen) (net.Listener, listener, error) {
	if l.Network == "unix" {
		os.Remove(l.Address)
		ln, err := net.Listen("unix", l.Address)
		if err == nil {
			err = chmodSocket(l.Address, 0o600)
		}
		return ln, listener{Endpoint: l.Endpoint, Addresses: []string{l.Address}, Transport: "unix", Admission: "peer_credentials"}, err
	}
	ln, err := net.Listen("tcp", l.Address)
	if err != nil {
		return nil, listener{}, err
	}
	log.Printf("rex: %s lets in anyone who reaches it, anonymously, with full access, as --allow-anonymous asks", l.Endpoint)
	return ln, listener{Endpoint: l.Endpoint, Addresses: []string{ln.Addr().String()}, Transport: "tcp", Admission: "anonymous"}, nil
}

// anonymous is who a client of a TCP listener is: no one the server can
// name.
func anonymous(c net.Conn) principal {
	return principal{Kind: "anonymous", Transport: "tcp", Display: "anonymous", RemoteAddr: c.RemoteAddr().String()}
}
