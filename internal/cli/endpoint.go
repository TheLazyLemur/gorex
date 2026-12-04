package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gorex/internal/rex"
)

// An endpoint, as -S, REX_SERVER, REX_HOME and a host's endpoints give
// it, is a socket or pipe (unix://, npipe://), a server's TCP address
// (http://, https://, or host:port), or a name: a host's label, else a
// machine's name, tried at Rex's port and HTTPS's.

// rexPort is the port Rex's servers listen on by default.
const rexPort = "7297"

// isSocket reports whether an endpoint is a socket or pipe.
func isSocket(endpoint string) bool {
	return strings.HasPrefix(endpoint, "unix://") || strings.HasPrefix(endpoint, "npipe://")
}

// isName reports whether an endpoint is a bare name, which may be a
// host's label: no scheme and no port.
func isName(endpoint string) bool {
	if strings.Contains(endpoint, "://") {
		return false
	}
	_, _, err := net.SplitHostPort(endpoint)
	return err != nil
}

// checkScheme refuses an endpoint whose scheme GoRex's CLI cannot use.
func checkScheme(endpoint string) error {
	scheme, _, ok := strings.Cut(endpoint, "://")
	switch {
	case !ok, slices.Contains([]string{"unix", "npipe", "http", "https"}, scheme):
		return nil
	case scheme == "ssh":
		// shortcut: ssh:// servers come with unit 6.2 (stories 80, 110), which reaches other machines.
		return usageError{fmt.Sprintf("GoRex does not reach ssh:// servers yet: %q", endpoint)}
	}
	return usageError{fmt.Sprintf("unsupported server endpoint scheme %q", scheme)}
}

// probeURLs are the URLs a TCP endpoint may be at, in the order Rex
// tries them: an http:// or https:// one as it is, an address with a
// port over HTTPS then plain HTTP, and a name at HTTPS's port and Rex's.
func probeURLs(endpoint string) []string {
	switch {
	case strings.HasPrefix(endpoint, "http://"), strings.HasPrefix(endpoint, "https://"):
		return []string{strings.TrimSuffix(endpoint, "/")}
	case !isName(endpoint):
		return []string{"https://" + endpoint, "http://" + endpoint}
	}
	return []string{"https://" + endpoint, "https://" + net.JoinHostPort(endpoint, rexPort), "http://" + net.JoinHostPort(endpoint, rexPort)}
}

// socketPath is the path of a socket or pipe endpoint.
func socketPath(endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Path == "" {
		return "", fmt.Errorf("%q names no socket", endpoint)
	}
	return filepath.FromSlash(u.Path), nil
}

// endpointName is what an endpoint is called when nothing else names
// it: its socket's name, or its address's host.
func endpointName(endpoint string) string {
	if isSocket(endpoint) {
		if p, err := socketPath(endpoint); err == nil {
			return filepath.Base(p)
		}
	}
	if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
		return u.Hostname()
	}
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		return host
	}
	return endpoint
}

// dialed is a connection to a server, and the endpoint it answered at:
// a socket's, or the URL a TCP address answered at.
type dialed struct {
	*rex.Client
	shown string
}

// dialEndpoint connects to the server at an endpoint that is not a name,
// starting none, and returns the attempts that failed, each as Rex words
// it.
func dialEndpoint(ctx context.Context, endpoint string) (dialed, []string) {
	if isSocket(endpoint) {
		sock, err := socketPath(endpoint)
		if err != nil {
			return dialed{}, []string{err.Error()}
		}
		c, err := rex.DialCLI(ctx, sock)
		if err != nil {
			return dialed{}, []string{"connecting to API control: " + err.Error()}
		}
		return dialed{c, rex.Endpoint(sock)}, nil
	}
	var failed []string
	for _, u := range probeURLs(endpoint) {
		c, err := rex.DialURL(ctx, u)
		if err == nil {
			return dialed{c, u}, nil
		}
		failed = append(failed, u+": connecting to API control: "+err.Error())
		if ctx.Err() != nil {
			break
		}
	}
	return dialed{}, failed
}

// noSocket reports whether an attempt failed for want of a socket at
// its path.
func noSocket(endpoint string) bool {
	sock, err := socketPath(endpoint)
	if err != nil {
		return false
	}
	_, err = os.Stat(sock)
	return errors.Is(err, fs.ErrNotExist)
}

// dialAddress connects to the server -S or REX_SERVER names when it is
// not a socket: a TCP address, or a name, a host's label first.
func (g *globals) dialAddress(ctx context.Context, addr string) (dialed, error) {
	if isName(addr) {
		if h, ok := g.findHost(addr); ok {
			return g.dialHost(ctx, h)
		}
	}
	d, failed := dialEndpoint(ctx, addr)
	if d.Client != nil {
		return d, nil
	}
	var lines []string
	for _, f := range failed {
		if u, err, ok := strings.Cut(f, ": connecting to API control: "); ok {
			f = "probing " + u + ": connecting to API control: " + err
		}
		lines = append(lines, f)
	}
	e := fail(exitUnreachable, "connecting to Rex server: %s", lines[0])
	e.lines = lines[1:]
	return dialed{}, e
}

// dialHost connects to a host at each of its endpoints in turn, the one
// that answered last first.
func (g *globals) dialHost(ctx context.Context, h listedHost) (dialed, error) {
	var lines []string
	for _, e := range rememberedFirst(h) {
		d, failed := dialEndpoint(ctx, e)
		if d.Client != nil {
			remember(h.ID, e)
			return d, nil
		}
		lines = append(lines, "  "+e+": "+strings.Join(failed, "; "))
		if ctx.Err() != nil {
			break
		}
	}
	e := fail(exitUnreachable, "host %q could not be reached:", h.Label)
	e.lines = lines
	return dialed{}, e
}
