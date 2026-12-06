//go:build darwin || freebsd || linux || windows

package rex

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Listen is an endpoint a server takes connections on, as rex server
// run's --listen and --extra-listen give it: a unix:// socket, or on
// Windows an npipe:// named pipe; a TCP
// address, as host:port or http://host:port, whose callers it cannot
// tell apart and lets in anonymously; or, through the machine's own
// tailscaled, a tailnet://host:port address or a tailnet-serve:///path
// socket that Tailscale Serve forwards to.
type Listen struct {
	// Endpoint is the endpoint as given, or a named pipe's as Rex names
	// it, and Network and Address what it listens on: unix, npipe, tcp,
	// tailnet or tailnet-serve.
	Endpoint, Network, Address string
}

// ParseListen checks an endpoint as Rex does, saying what is wrong with
// it in Rex's words; whether a TCP one may let anyone in is the caller's
// to decide.
func ParseListen(endpoint string) (Listen, error) {
	scheme, rest, hasScheme := strings.Cut(endpoint, "://")
	scheme = strings.ToLower(scheme)
	if !hasScheme {
		for _, s := range []string{"tailnet", "tailnet-serve"} {
			if strings.HasPrefix(strings.ToLower(endpoint), s+":") {
				return Listen{}, fmt.Errorf("listen endpoint %q requires %s:// syntax", endpoint, s)
			}
		}
	}
	if hasScheme && scheme == "npipe" || strings.HasPrefix(strings.ToLower(endpoint), `\\.\pipe\`) {
		return parsePipe(endpoint)
	}
	switch {
	case hasScheme && scheme == "unix":
		u, err := url.Parse(endpoint)
		switch {
		case err == nil && u.User != nil:
			return Listen{}, fmt.Errorf("server endpoint %q must not include user information", endpoint)
		case err == nil && (u.RawQuery != "" || u.Fragment != ""):
			return Listen{}, fmt.Errorf("server endpoint %q must not include a query or fragment", endpoint)
		case err == nil && u.Host != "":
			return Listen{}, fmt.Errorf("Unix server endpoint %q must not include a host", endpoint)
		case err != nil || !filepath.IsAbs(filepath.FromSlash(u.Path)):
			return Listen{}, fmt.Errorf("Unix server endpoint %q must contain an absolute path", endpoint)
		}
		return Listen{endpoint, "unix", filepath.FromSlash(u.Path)}, nil
	case hasScheme && scheme == "ssh":
		return Listen{}, fmt.Errorf("listen endpoint %q is an ssh:// URL, which only a client can use. A server listens on its own socket, and clients reach it through ssh", endpoint)
	case hasScheme && (scheme == "tailnet" || scheme == "tailnet-serve"):
		return parseTailnet(endpoint, scheme)
	case hasScheme && scheme != "http":
		return Listen{}, fmt.Errorf("unsupported server endpoint scheme %q", scheme)
	case hasScheme:
		if u, err := url.Parse(endpoint); err == nil {
			switch _, hasPassword := u.User.Password(); {
			case hasPassword:
				return Listen{}, fmt.Errorf("server endpoint %q must not include a password", endpoint)
			case u.User != nil:
				return Listen{}, fmt.Errorf("listen endpoint %q must not include user information", endpoint)
			case u.RawQuery != "" || u.Fragment != "":
				return Listen{}, fmt.Errorf("server endpoint %q must not include a query or fragment", endpoint)
			}
		}
		if strings.Contains(rest, "/") {
			return Listen{}, errors.New("HTTP listen endpoints must not include a path")
		}
	default:
		rest = endpoint
	}
	if _, _, err := net.SplitHostPort(rest); err != nil {
		return Listen{}, fmt.Errorf("parsing TCP listen address %q: %v", rest, err)
	}
	return Listen{endpoint, "tcp", rest}, nil
}

// parsePipe checks a named pipe's endpoint as Rex does on Windows, where
// it is npipe:////./pipe/<name> or \\.\pipe\<name>, and names it in the
// first form; elsewhere it refuses it.
func parsePipe(endpoint string) (Listen, error) {
	if localTransport != "named_pipe" {
		return Listen{}, fmt.Errorf("named-pipe listeners are Windows-only: %s", endpoint)
	}
	path := endpoint
	if u, err := url.Parse(endpoint); strings.Contains(endpoint, "://") {
		if err != nil || u.Host != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return Listen{}, fmt.Errorf("named pipe endpoint %q must not include a host, user information, a query, or a fragment", endpoint)
		}
		path = filepath.FromSlash(u.Path)
	}
	name, ok := strings.CutPrefix(strings.ToLower(path), `\\.\pipe\`)
	switch {
	case !ok:
		return Listen{}, fmt.Errorf(`named pipe endpoint %q must use npipe:////./pipe/<name> or \\.\pipe\<name>`, endpoint)
	case name == "" || strings.ContainsAny(name, `/\`):
		return Listen{}, fmt.Errorf("named pipe endpoint %q requires a non-empty name without separators", endpoint)
	}
	name = path[len(path)-len(name):]
	return Listen{"npipe:////./pipe/" + name, "npipe", `\\.\pipe\` + name}, nil
}

// parseTailnet checks a tailnet:// or tailnet-serve:// endpoint as Rex
// does: a host:port whose host, when there is one, is an IP address, or
// a socket's absolute path.
func parseTailnet(endpoint, scheme string) (Listen, error) {
	u, err := url.Parse(endpoint)
	switch {
	case err != nil:
		return Listen{}, fmt.Errorf("parsing listen endpoint %q: %v", endpoint, err)
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(endpoint, "#"):
		return Listen{}, fmt.Errorf("listen endpoint %q must not include user information, a query, or a fragment", endpoint)
	case scheme == "tailnet-serve" && (u.Host != "" || !filepath.IsAbs(u.Path)):
		return Listen{}, fmt.Errorf("tailnet-serve endpoint %q must contain an absolute path and no host", endpoint)
	case scheme == "tailnet-serve":
		return Listen{endpoint, scheme, filepath.Clean(u.Path)}, nil
	case u.Path != "":
		return Listen{}, fmt.Errorf("tailnet endpoint %q must not include a path", endpoint)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || port == "" {
		return Listen{}, fmt.Errorf("tailnet endpoint %q requires a host:port (host may be empty)", endpoint)
	}
	if _, err := netip.ParseAddr(host); host != "" && err != nil {
		return Listen{}, fmt.Errorf("tailnet endpoint %q requires an IP literal host", endpoint)
	}
	return Listen{endpoint, scheme, u.Host}, nil
}

// listenExtra listens on l, through t for a tailnet endpoint, and
// returns how server.status lists it.
func listenExtra(l Listen, t *tailscaled) ([]net.Listener, listener, error) {
	switch l.Network {
	case "tailnet", "tailnet-serve":
		return t.listen(l)
	case "unix":
		ln, err := listenSocket(l)
		return []net.Listener{ln}, listener{Endpoint: l.Endpoint, Addresses: []string{l.Address}, Transport: "unix", Admission: "peer_credentials"}, err
	case "npipe":
		ln, err := listenLocal(l.Address)
		return []net.Listener{ln}, listener{Endpoint: l.Endpoint, Addresses: []string{l.Address}, Transport: localTransport, Admission: "peer_credentials"}, err
	}
	ln, err := net.Listen("tcp", l.Address)
	if err != nil {
		return nil, listener{}, fmt.Errorf("listening on %s: %w", l.Endpoint, err)
	}
	log.Printf("rex: %s lets in anyone who reaches it, anonymously, with full access, as --allow-anonymous asks", l.Endpoint)
	return []net.Listener{ln}, listener{Endpoint: l.Endpoint, Addresses: []string{ln.Addr().String()}, Transport: "tcp", Admission: "anonymous"}, nil
}

// listenSocket listens on l's socket, which only the server's user may
// open, in place of a stale one; as Rex's, it leaves alone a file that is
// no socket, and a socket a server still answers on.
func listenSocket(l Listen) (net.Listener, error) {
	if fi, err := os.Lstat(l.Address); err == nil {
		if fi.Mode().Type() != os.ModeSocket {
			return nil, fmt.Errorf("refusing to replace non-socket path %s", l.Address)
		}
		if c, err := net.DialTimeout("unix", l.Address, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("server endpoint is already in use at %s", l.Endpoint)
		}
		os.Remove(l.Address)
	}
	ln, err := net.Listen("unix", l.Address)
	if err == nil {
		err = chmodSocket(l.Address, 0o600)
	}
	return ln, err
}

// anonymous is who a client of a TCP listener is: no one the server can
// name.
func anonymous(c net.Conn) principal {
	return principal{Kind: "anonymous", Transport: "tcp", Display: "anonymous", RemoteAddr: c.RemoteAddr().String()}
}
