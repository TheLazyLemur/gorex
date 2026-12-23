//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// wireRelay carries the connections of one server to another, recording
// the messages of the control ones, and changes them as a test asks.
type wireRelay struct {
	sock, to string
	at       string // its address for a server's host list
	mu       sync.Mutex
	log      []string
	conns    int
	open     map[int][2]*websocket.Conn
	stalled  chan struct{} // while not nil, nothing passes until it closes
	refusing bool
	// change gives what is passed on for a message, to the host ("->") or
	// from it ("<-"), nil for nothing.
	change func(way string, msg []byte) [][]byte
	data   func(way string, msg []byte) [][]byte // the same of data connections
}

func newWireRelay(t *testing.T, to string) *wireRelay {
	r := &wireRelay{sock: socketIn(testDir(t)), to: to, open: map[int][2]*websocket.Conn{}}
	l, err := listenLocal(r.sock)
	if err != nil {
		t.Fatal(err)
	}
	r.at = Endpoint(r.sock)
	srv := &http.Server{Handler: r}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close(); r.do("cut") })
	if runtime.GOOS == "windows" {
		// Rex's server doesn't reach a host through a named pipe there.
		web := httptest.NewServer(r)
		t.Cleanup(web.Close)
		r.at = web.URL
	}
	return r
}

func (r *wireRelay) taken() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	log := r.log
	r.log = nil
	return log
}

func (r *wireRelay) note(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.log = append(r.log, fmt.Sprintf(format, args...))
}

// do cuts every connection, stalls what they carry, lets it go on again,
// or refuses new connections, or takes them again.
func (r *wireRelay) do(what string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch what {
	case "cut":
		for n, c := range r.open {
			c[0].CloseNow()
			c[1].CloseNow()
			delete(r.open, n)
		}
	case "stall":
		r.stalled = make(chan struct{})
	case "go":
		close(r.stalled)
		r.stalled = nil
	case "refuse", "accept":
		r.refusing = what == "refuse"
	}
}

func (r *wireRelay) wait(ctx context.Context) {
	r.mu.Lock()
	stalled := r.stalled
	r.mu.Unlock()
	if stalled != nil {
		select {
		case <-stalled:
		case <-ctx.Done():
		}
	}
}

func (r *wireRelay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.conns++
	n, refusing := r.conns, r.refusing
	r.mu.Unlock()
	r.note("%d open %s %s %v", n, req.Method, req.URL, req.Header["Sec-Websocket-Protocol"])
	if refusing {
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			c.Close()
		}
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dialPath(ctx, r.to) }}}
	if req.Header.Get("Upgrade") == "" {
		http.Error(w, "the relay carries WebSockets", http.StatusNotFound)
		return
	}
	var subs []string
	for _, h := range req.Header["Sec-Websocket-Protocol"] {
		for _, s := range strings.Split(h, ",") {
			subs = append(subs, strings.TrimSpace(s))
		}
	}
	dial, dialled := context.WithTimeout(ctx, 10*time.Second)
	defer dialled()
	up, res, err := websocket.Dial(dial, "ws://rex"+req.URL.RequestURI(), &websocket.DialOptions{HTTPClient: hc, Subprotocols: subs})
	if err != nil {
		r.note("%d dial: %v", n, err)
		if res != nil {
			w.WriteHeader(res.StatusCode)
		} else if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			c.Close()
		}
		return
	}
	down, err := websocket.Accept(w, req, &websocket.AcceptOptions{Subprotocols: []string{up.Subprotocol()}, InsecureSkipVerify: true})
	if err != nil {
		up.CloseNow()
		return
	}
	up.SetReadLimit(-1)
	down.SetReadLimit(-1)
	r.mu.Lock()
	r.open[n] = [2]*websocket.Conn{down, up}
	r.mu.Unlock()
	control := up.Subprotocol() == controlProtocol
	pass := func(way string, from, to *websocket.Conn) {
		defer cancel()
		for {
			typ, b, err := from.Read(ctx)
			if err != nil {
				r.note("%d %s ends: %v", n, way, err)
				code := websocket.CloseStatus(err)
				if code > 0 {
					to.Close(code, closeReason(err))
				} else {
					to.CloseNow()
				}
				return
			}
			r.wait(ctx)
			msgs := [][]byte{b}
			if control {
				r.note("%d %s %s", n, way, b)
				r.mu.Lock()
				change := r.change
				r.mu.Unlock()
				if change != nil {
					msgs = change(way, b)
				}
			} else if typ == websocket.MessageBinary {
				r.note("%d %s data %.60q", n, way, b)
				r.mu.Lock()
				change := r.data
				r.mu.Unlock()
				if change != nil {
					msgs = change(way, b)
				}
			} else {
				r.note("%d %s text %s", n, way, b)
			}
			for _, m := range msgs {
				if to.Write(ctx, typ, m) != nil {
					return
				}
			}
		}
	}
	done := make(chan struct{})
	go func() { pass("->", down, up); close(done) }()
	pass("<-", up, down)
	<-done
	r.mu.Lock()
	delete(r.open, n)
	r.mu.Unlock()
}

func closeReason(err error) string {
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		return ce.Reason
	}
	return ""
}
