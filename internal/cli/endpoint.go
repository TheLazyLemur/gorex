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

// isSocket reports whether an endpoint is a socket or pipe.
func isSocket(endpoint string) bool {
	return strings.HasPrefix(endpoint, "unix://") || strings.HasPrefix(endpoint, "npipe://")
}

// checkScheme refuses an endpoint whose scheme GoRex's CLI cannot use.
func checkScheme(endpoint string) error {
	scheme, _, ok := strings.Cut(endpoint, "://")
	switch {
	case !ok, slices.Contains([]string{"unix", "npipe", "http", "https", "ssh"}, scheme):
		return nil
	}
	return usageError{fmt.Sprintf("unsupported server endpoint scheme %q", scheme)}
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
	if strings.HasPrefix(endpoint, "ssh://") {
		d, err := dialSSH(ctx, endpoint)
		if err != nil {
			return dialed{}, []string{"connecting to Rex server " + endpoint + ": " + err.Error()}
		}
		return d, nil
	}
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
	for _, u := range rex.ProbeURLs(endpoint) {
		c, err := rex.DialURL(ctx, u, thisMachine())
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

// thisMachine is the socket of this machine's server, through which the
// command line reaches tailnet hosts, as Rex's: REX_SERVER's when it names
// one, else GoRex's own.
func thisMachine() string {
	if v := os.Getenv("REX_SERVER"); isSocket(v) {
		if sock, err := socketPath(v); err == nil {
			return sock
		}
	}
	return rex.SocketPath()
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
	if rex.IsName(addr) {
		if h, ok := g.findHost(addr); ok {
			return g.dialHost(ctx, h)
		}
	}
	if strings.HasPrefix(addr, "ssh://") {
		d, err := dialSSH(ctx, addr)
		var se *sshError
		switch {
		case errors.As(err, &se):
			e := fail(exitUnreachable, "connecting to Rex server %s: %s", addr, se.msg)
			e.lines = se.lines
			return dialed{}, e
		case ctx.Err() != nil:
			return dialed{}, fail(exitUnreachable, "connecting to Rex server %s timed out after %s; increase --timeout: %v", addr, g.timeout, ctx.Err())
		case err != nil:
			return dialed{}, fail(exitUnreachable, "connecting to Rex server %s: %v", addr, err)
		}
		return d, nil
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
