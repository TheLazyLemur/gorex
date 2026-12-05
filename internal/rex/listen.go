//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Listen is an endpoint a server takes connections on besides its
// socket, as rex server run's --extra-listen gives it: a unix:// socket,
// or a TCP address, as host:port or http://host:port, whose callers it
// cannot tell apart and lets in anonymously.
type Listen struct {
	// Endpoint is the endpoint as given, and Network and Address what
	// it listens on.
	Endpoint, Network, Address string
}

// ParseListen checks an endpoint of the flag named flag as Rex does: a
// TCP one only with allowAnonymous, as it lets in anyone who can reach it.
func ParseListen(flag, endpoint string, allowAnonymous bool) (Listen, error) {
	invalid := func(format string, args ...any) (Listen, error) {
		return Listen{}, fmt.Errorf("invalid --%s %q: %s", flag, endpoint, fmt.Sprintf(format, args...))
	}
	scheme, rest, hasScheme := strings.Cut(endpoint, "://")
	switch {
	case hasScheme && scheme == "unix":
		u, err := url.Parse(endpoint)
		if err != nil || u.Path == "" {
			return invalid("a unix:// endpoint names a socket's path")
		}
		return Listen{endpoint, "unix", filepath.FromSlash(u.Path)}, nil
	case hasScheme && scheme == "ssh":
		return invalid("an ssh:// endpoint is a client's way to a server, which listens on its own socket")
	case hasScheme && scheme == "tailnet", hasScheme && scheme == "tailnet-serve":
		// shortcut: tailnet listeners come with Tailscale (story 83, unit 6.2 on).
		return invalid("GoRex does not listen on a tailnet yet")
	case hasScheme && scheme != "http":
		return invalid("unsupported server endpoint scheme %q", scheme)
	case !hasScheme:
		rest = endpoint
	}
	if _, _, err := net.SplitHostPort(rest); err != nil {
		return invalid("parsing TCP listen address %q: %v", rest, err)
	}
	if !allowAnonymous {
		return invalid("GoRex cannot tell who connects to a TCP endpoint, so anyone who reaches it would get in with full access; serve it anyway with --allow-anonymous")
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
