//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/paths"
)

// tailscaled is the machine's own Tailscale, through which the server's
// tailnet:// and tailnet-serve:// listeners learn who their callers are:
// its LocalAPI, and the user it runs as, the owner of its socket, which
// only a listener that must tell tailscaled's connections apart asks for,
// as Rex's: Windows names none.
type tailscaled struct {
	lc     *local.Client
	socket string
	uid    int
	// allowIdentified lets in everyone tailscaled identifies, not only
	// the user who owns the host.
	allowIdentified bool
}

// unclassified is what a caller its listener could not identify hears;
// the server's log says why.
const unclassified = "connection was not classified by its listener"

// newTailscaled reaches the tailscaled whose LocalAPI socket is socket,
// the platform's when empty, waiting a while for one still starting, as
// Rex's does.
func newTailscaled(socket string, allowIdentified bool) (*tailscaled, error) {
	lc := &local.Client{Socket: socket, UseSocketOnly: socket != ""}
	if socket == "" {
		socket = paths.DefaultTailscaledSocket()
	}
	var err error
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err = lc.Status(ctx)
		cancel()
		if err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	return &tailscaled{lc: lc, socket: socket, allowIdentified: allowIdentified}, nil
}

// admission is how server.status lists the listeners' rule.
func (t *tailscaled) admission() string {
	if t.allowIdentified {
		return "tailscale_identified"
	}
	return "tailscale_owner"
}

// listen listens on l, a tailnet:// address or a tailnet-serve:// socket.
func (t *tailscaled) listen(l Listen) ([]net.Listener, listener, error) {
	info := listener{Endpoint: l.Endpoint, Transport: "tailscale", Admission: t.admission()}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := t.lc.StatusWithoutPeers(ctx)
	if err != nil {
		return nil, info, err
	}
	if l.Network == "tailnet-serve" {
		if t.uid, err = socketOwner(t.socket); err != nil {
			return nil, info, err
		}
		if err := os.MkdirAll(filepath.Dir(l.Address), 0o700); err != nil {
			return nil, info, err
		}
		ln, err := listenSocket(l)
		if err != nil {
			return nil, info, err
		}
		if _, why := t.owner(ctx); why != "" && !t.allowIdentified {
			log.Printf("rex: tailscaled has not reported this host's owner yet; requests are refused until it does (state %s)", st.BackendState)
		}
		log.Printf("rex: serve socket %s accepts connections from uid %d (owner of %s)", l.Address, t.uid, t.socket)
		info.Addresses = []string{l.Address}
		return []net.Listener{tailnetdListener{ln, t, l.Network, false}}, info, nil
	}
	host, port, _ := net.SplitHostPort(l.Address)
	if !st.TUN {
		// tailscaled's netstack hands each connection to the host's
		// loopback address, on the port it came to.
		if host != "" {
			return nil, info, fmt.Errorf("tailscaled uses userspace networking, which delivers connections for every tailnet address to 127.0.0.1, so GoRex cannot listen on %s alone; use tailnet://:%s", host, port)
		}
		if runtime.GOOS != "linux" {
			// Elsewhere loopbackUID cannot tell tailscaled's connections from anyone's.
			return nil, info, errors.New("tailscaled uses userspace networking, which tailnet:// supports only on Linux; run tailscaled with a TUN device, or use GoRex's own Tailscale node with rex server tailscale on")
		}
		if t.uid, err = socketOwner(t.socket); err != nil {
			return nil, info, err
		}
		ln, err := net.Listen("tcp4", "127.0.0.1:"+port)
		if err != nil {
			return nil, info, err
		}
		log.Printf("rex: tailnet listener bound at %s, userspace networking, tailscaled uid %d", ln.Addr(), t.uid)
		info.Addresses = []string{ln.Addr().String()}
		return []net.Listener{tailnetdListener{ln, t, l.Network, true}}, info, nil
	}
	var hosts []string
	for _, ip := range st.TailscaleIPs {
		if host == "" || ip == netip.MustParseAddr(host) {
			hosts = append(hosts, ip.String())
		}
	}
	if host != "" && len(hosts) == 0 {
		return nil, info, fmt.Errorf("%s is not one of this host's tailnet addresses: %v", host, st.TailscaleIPs)
	}
	if len(hosts) == 0 {
		return nil, info, errors.New("tailscaled reports no tailnet address for this host yet")
	}
	var lns []net.Listener
	for _, h := range hosts {
		ln, err := net.Listen("tcp", net.JoinHostPort(h, port))
		if err != nil {
			for _, ln := range lns {
				ln.Close()
			}
			return nil, info, err
		}
		log.Printf("rex: tailnet listener bound at %s", ln.Addr())
		lns = append(lns, tailnetdListener{ln, t, l.Network, false})
		info.Addresses = append(info.Addresses, ln.Addr().String())
	}
	return lns, info, nil
}

// owner is the Tailscale user who owns the host, or why there is none to
// let in.
func (t *tailscaled) owner(ctx context.Context) (int64, string) {
	st, err := t.lc.StatusWithoutPeers(ctx)
	switch {
	case err != nil || st.Self == nil || st.Self.UserID.IsZero():
		return 0, "tailscaled has not reported this host's owner yet"
	case st.Self.Tags != nil && st.Self.Tags.Len() > 0:
		return 0, fmt.Sprintf("this host is tagged (%s); owner-only admission admits nobody; pass --tailnet-allow-identified", strings.Join(st.Self.Tags.AsSlice(), ", "))
	}
	return int64(st.Self.UserID), ""
}

// tailnetdListener is a listener of tailscaled's callers, whose
// connections it lets identify them.
type tailnetdListener struct {
	net.Listener
	t *tailscaled
	// network is tailnet or tailnet-serve; userspace says tailscaled
	// delivers a tailnet listener's connections over loopback.
	network   string
	userspace bool
}

func (l tailnetdListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &tailnetdConn{Conn: c, l: l}, nil
}

// tailnetdConn is a connection through tailscaled.
type tailnetdConn struct {
	net.Conn
	l tailnetdListener
	// fromTailscaled says why the connection is not tailscaled's, once
	// asked; a tailnet listener's caller is the same for every request.
	once           sync.Once
	fromTailscaled error
	who            *apitype.WhoIsResponse
}

// identify is who made r, or what the caller hears when the server does
// not let them in.
func (c *tailnetdConn) identify(r *http.Request) (principal, string) {
	t := c.l.t
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	c.once.Do(func() {
		c.fromTailscaled = c.checkFromTailscaled()
		if c.fromTailscaled == nil && c.l.network == "tailnet" {
			if who, err := t.lc.WhoIs(ctx, c.RemoteAddr().String()); err == nil {
				c.who = who
			} else {
				c.fromTailscaled = errors.New("tailscaled did not forward this connection from a tailnet node")
			}
		}
	})
	anon := principal{Kind: "anonymous", Transport: "tailscale", Display: "anonymous", RemoteAddr: c.RemoteAddr().String()}
	if c.fromTailscaled != nil {
		log.Printf("rex: could not identify a connection from %s, so its requests are refused: %v", c.RemoteAddr(), c.fromTailscaled)
		return anon, unclassified
	}
	who := c.who
	if c.l.network == "tailnet-serve" {
		login := r.Header.Get("Tailscale-User-Login")
		if login == "" {
			return anon, "no Tailscale identity was forwarded; tagged devices have none, and this socket accepts only Tailscale Serve"
		}
		fwd := r.Header.Values("X-Forwarded-For")
		var ip netip.Addr
		var err error
		if len(fwd) == 1 {
			ip, err = netip.ParseAddr(strings.TrimSpace(fwd[0]))
		}
		if len(fwd) != 1 || err != nil {
			return anon, "X-Forwarded-For must be exactly one IP address"
		}
		anon.RemoteAddr = ip.String()
		if who, err = t.lc.WhoIs(ctx, ip.String()); err != nil {
			log.Printf("rex: could not identify a request forwarded from %s, so it is refused: %v", ip, err)
			return anon, unclassified
		}
		if who.UserProfile == nil || who.UserProfile.LoginName != login {
			return anon, "forwarded identity does not match tailscaled"
		}
	}
	if who.Node == nil || who.UserProfile == nil {
		return anon, unclassified
	}
	node, _, _ := strings.Cut(who.Node.Name, ".")
	p := principal{Kind: "tailscale", Transport: "tailscale", RemoteAddr: anon.RemoteAddr, Node: node, Tags: who.Node.Tags, Path: []string{c.l.network}}
	if who.Node.IsTagged() {
		p.Display = node
	} else {
		p.Display, p.UserID, p.LoginName = who.UserProfile.LoginName, who.UserProfile.ID.String(), who.UserProfile.LoginName
	}
	if t.allowIdentified {
		return p, ""
	}
	owner, why := t.owner(ctx)
	if why == "" && (who.Node.IsTagged() || int64(who.UserProfile.ID) != owner) {
		why = fmt.Sprintf("%s is not this host's owner; pass --tailnet-allow-identified to admit every identified caller", p.Display)
	}
	return p, why
}

// checkFromTailscaled refuses a connection that tailscaled did not open:
// one of another user's on the serve socket, or on the loopback address
// a userspace tailscaled delivers to.
func (c *tailnetdConn) checkFromTailscaled() error {
	uid := -1
	switch {
	case c.l.network == "tailnet-serve":
		if p := peerPrincipal(c.Conn); p.UID != nil {
			uid = *p.UID
		}
	case c.l.userspace:
		var err error
		if uid, err = loopbackUID(c.Conn); err != nil {
			return err
		}
	default:
		return nil
	}
	if uid != c.l.t.uid {
		return fmt.Errorf("connection is not from tailscaled: it was opened by user %d, and tailscaled runs as user %d", uid, c.l.t.uid)
	}
	return nil
}
