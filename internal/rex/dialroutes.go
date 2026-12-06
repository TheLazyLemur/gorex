//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tailscale.com/net/tsaddr"
)

// dialProtocol is what a dial route's request asks to upgrade to: a plain
// stream of bytes to where it leads.
const dialProtocol = "rex.bytes.v1"

// refuseDial answers a dial route's request with Rex's JSON error, its
// code left out when it has none.
func refuseDial(w http.ResponseWriter, status int, code, format string, args ...any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
		Code  string `json:"code,omitempty"`
	}{fmt.Sprintf(format, args...), code})
}

// dialAsked reports whether a dial route's request may go on, answering
// it when not, as Rex checks it: an upgrade to dialProtocol, asked over
// the server's socket or pipe.
func dialAsked(w http.ResponseWriter, r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), dialProtocol) {
		refuseDial(w, http.StatusBadRequest, "", "ask to upgrade to %s", dialProtocol)
		return false
	}
	if !peer(r).local() {
		refuseDial(w, http.StatusForbidden, "", "method %q requires the local Unix socket", r.URL.Path)
		return false
	}
	return true
}

// serveTailnetDial is GET /api/tailnet/dial, which connects a client on
// the server's machine to a host of its host list on the tailnet,
// through built-in Tailscale while its outbound is on.
func (s *Server) serveTailnetDial(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	host := q.Get("host")
	port, err := strconv.ParseUint(q.Get("port"), 10, 16)
	if host == "" || err != nil || port == 0 {
		refuseDial(w, http.StatusBadRequest, "", "name the device as host and a port from 1 to 65535 as port")
		return
	}
	if !dialAsked(w, r) {
		return
	}
	addr := net.JoinHostPort(host, strconv.FormatUint(port, 10))
	n, st := s.tailnetOn()
	switch {
	case !onTailnet(n, host):
		refuseDial(w, http.StatusBadRequest, CodeBadRequest, "%s is not a tailnet name or address", host)
	case !s.listed(host, int(port)):
		refuseDial(w, http.StatusForbidden, "refused", "%s is not an address of a host in this server's host list; add the host first", addr)
	case n == nil:
		refuseDial(w, http.StatusConflict, CodeConflict, "turn on Tailscale before connecting to a tailnet device")
	case st.State != "running":
		refuseDial(w, http.StatusConflict, CodeConflict, "Tailscale is %s, so it can't connect to a tailnet device yet", st.State)
	case !n.outbound.Load():
		refuseDial(w, http.StatusConflict, CodeConflict, "turn on outbound connections for Tailscale before connecting to a tailnet device")
	default:
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		conn, err := n.ts.Dial(ctx, "tcp", addr)
		if err == nil && q.Get("tls") == "1" {
			tc := tls.Client(conn, &tls.Config{ServerName: strings.Trim(host, "[].")})
			if err = tc.HandshakeContext(ctx); err != nil {
				conn.Close()
			}
			conn = tc
		}
		if err != nil {
			refuseDial(w, http.StatusBadGateway, "", "connecting to %s through Tailscale: %v", addr, err)
			return
		}
		relayDial(w, conn)
	}
}

// onTailnet reports whether host names a tailnet device: a Tailscale
// address, a name under ts.net, or one under the tailnet's own MagicDNS
// suffix while the node knows it.
func onTailnet(n *tailnetNode, host string) bool {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return tsaddr.IsTailscaleIP(ip)
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	return strings.HasSuffix(name, ".ts.net") || n != nil && n.reaches(net.JoinHostPort(host, "0"))
}

// listed reports whether host and port are an address of a host of the
// server's list: an endpoint naming no port names its scheme's, HTTPS's
// when it has none.
func (s *Server) listed(host string, port int) bool {
	s.mu.Lock()
	f, err := s.readHosts()
	var list []listedHost
	if err == nil {
		list, _ = s.hostList(f)
	}
	s.mu.Unlock()
	want := strings.ToLower(strings.Trim(host, "[]."))
	for _, h := range list {
		var rec hostRecord
		json.Unmarshal(h.raw, &rec)
		for _, e := range rec.Endpoints {
			if !strings.Contains(e, "://") {
				e = "https://" + e
			}
			u, err := url.Parse(e)
			if err != nil || u.Scheme != "http" && u.Scheme != "https" {
				continue
			}
			p := map[string]string{"http": "80", "https": "443"}[u.Scheme]
			if u.Port() != "" {
				p = u.Port()
			}
			if strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")) == want && p == strconv.Itoa(port) {
				return true
			}
		}
	}
	return false
}

// relayDial answers a dial route's request with the switch to
// dialProtocol, then relays bytes between its connection and conn until
// either ends.
func relayDial(w http.ResponseWriter, conn net.Conn) {
	defer conn.Close()
	client, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", dialProtocol)
	if rw.Flush() != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(conn, rw); done <- struct{}{} }()
	go func() { io.Copy(client, conn); done <- struct{}{} }()
	<-done
}

// serverID is a paired server's ID, as its pair:// endpoint names it.
var serverID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// servePairingDial is GET /api/pairing/dial, which in Rex connects a
// client on the server's machine to a server this device paired with,
// through the one tunnel the server keeps to it. GoRex cannot pair, so it
// checks a request as Rex does and answers that no such server is paired.
func servePairingDial(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("server")
	if id == "" {
		refuseDial(w, http.StatusBadRequest, "", "name the paired server by its ID as server")
		return
	}
	if !dialAsked(w, r) {
		return
	}
	if !serverID.MatchString(id) {
		refuseDial(w, http.StatusBadRequest, CodeBadRequest, "%q is not a paired server's ID, which is 32 hex digits", id)
		return
	}
	refuseDial(w, http.StatusNotFound, CodeNotFound, "this device hasn't paired with this server (this device has not paired with that server)")
}
