package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"gorex/internal/rex"
	"gorex/internal/rexlua"
)

// luaPluginCmd is the process the server starts for a Lua module that
// rex.plugin names: a block plugin, which REX_PLUGIN_PIPES gives its pipes.
func luaPluginCmd() *cobra.Command {
	var root, file, endpoint string
	cmd := &cobra.Command{
		Use:   "lua-plugin",
		Short: "Run a Lua module as a block plugin, for the server",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			in, out, err := pluginPipes(os.Getenv("REX_PLUGIN_PIPES"))
			if err != nil {
				return err
			}
			// They are this process's alone, not those of what the module runs.
			os.Unsetenv("REX_PLUGIN_PIPES")
			return rexlua.RunPlugin(rexlua.PluginOptions{Root: root, File: file, In: in, Out: out, Log: os.Stderr, Host: &pluginHost{endpoint: endpoint}})
		},
	}
	cmd.Flags().StringVar(&root, "root", "", "the `DIRECTORY` modules are found in")
	cmd.Flags().StringVar(&file, "file", "", "the module's `FILE`")
	cmd.Flags().StringVar(&endpoint, "endpoint", "", "the `ADDRESS` of the server")
	cmd.MarkFlagRequired("root")
	cmd.MarkFlagRequired("file")
	cmd.MarkFlagRequired("endpoint")
	return cmd
}

// pluginPipes opens the pipes a plugin talks to its server over, as
// REX_PLUGIN_PIPES numbers them.
func pluginPipes(v string) (in, out *os.File, err error) {
	a, b, _ := strings.Cut(v, ",")
	from, errA := strconv.ParseUint(a, 10, 16)
	to, errB := strconv.ParseUint(b, 10, 16)
	if errA != nil || errB != nil {
		return nil, nil, fmt.Errorf("REX_PLUGIN_PIPES=%q does not name two pipes: the server starts this command, for a plugin written in Lua", v)
	}
	closeOnExec(uintptr(from))
	closeOnExec(uintptr(to))
	return os.NewFile(uintptr(from), "hello"), os.NewFile(uintptr(to), "welcome"), nil
}

// pluginHost is what a Lua module's calls reach: the server that runs it,
// which it connects to at the first call.
type pluginHost struct {
	endpoint string
	// own is the connection rex.call and the like use, attached to no
	// session unless the module listens, and session the one for the calls of
	// a block in its session.
	own, session pluginConn
}

// pluginConn is a connection opened when it is first used.
type pluginConn struct {
	mu   sync.Mutex
	host *cliHost
}

// open gives the connection, attached with scope unless it is empty.
func (c *pluginConn) open(endpoint, scope string) (*cliHost, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.host != nil {
		select {
		case <-c.host.s.Closed():
			c.host.s.Close()
			c.host = nil
		default:
			return c.host, nil
		}
	}
	// A server whose own address is TCP is not reached, as in Rex.
	sock, err := socketPath(endpoint)
	if err != nil {
		return nil, err
	}
	g := &globals{timeout: 10 * time.Second, autostartSet: func() bool { return true }}
	s, err := g.connectTo(target{sock: sock, endpoint: endpoint})
	if err != nil {
		return nil, fmt.Errorf("the Rex server at %s did not answer: %w", endpoint, err)
	}
	if scope != "" {
		if err := s.call("session.attach_all", map[string]any{"event_scope": scope}, nil); err != nil {
			s.Close()
			return nil, err
		}
	}
	c.host = &cliHost{s: s, plugin: true}
	return c.host, nil
}

// noAnswer words a call that had no answer as Rex does.
func noAnswer(host *cliHost, err error) error {
	var api *rex.APIError
	if err != nil && !errors.As(err, &api) && errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("no answer within %v", host.s.g.timeout)
	}
	return err
}

// Listen hears every event of the server's, on another connection when one
// is lost, until none can be made. The server may still be starting as it
// starts its plugins.
func (h *pluginHost) Listen(fn func(rexlua.Event)) error {
	for tries := 1; ; tries++ {
		host, err := h.own.open(h.endpoint, "")
		if err == nil {
			host.s.OnEvent(func(e rex.Event) {
				if ev, ok := rex.ScriptEvent(e, "", true); ok {
					fn(ev)
				}
			})
			err = host.s.call("session.attach_all", map[string]any{"event_scope": "all"}, nil)
		}
		if err == nil {
			<-host.s.Closed()
			tries = 0
		} else if tries == 20 {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (h *pluginHost) Call(method string, args json.RawMessage) (json.RawMessage, error) {
	host, err := h.own.open(h.endpoint, "")
	if err != nil {
		return nil, err
	}
	out, err := host.Call(method, args)
	return out, noAnswer(host, err)
}

func (h *pluginHost) CallSession(method string, args json.RawMessage) (json.RawMessage, error) {
	// Attached to all of them, it may name any session and joins none.
	host, err := h.session.open(h.endpoint, "session")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), host.s.g.timeout)
	defer cancel()
	var out json.RawMessage
	err = host.s.CallContext(ctx, method, args, &out)
	var api *rex.APIError
	if errors.As(err, &api) {
		msg, malformed := strings.CutPrefix(api.Msg, fmt.Sprintf("netapi: decoding args for %q: ", method))
		if malformed && !strings.HasPrefix(method, "session.") {
			msg = "calling a block method: " + msg
		}
		return nil, errors.New(msg)
	}
	return out, noAnswer(host, err)
}

func (h *pluginHost) Invoke(name string, args json.RawMessage, scope rexlua.Scope) (json.RawMessage, error) {
	host, err := h.own.open(h.endpoint, "")
	if err != nil {
		return nil, err
	}
	out, err := host.Invoke(name, args, scope)
	return out, noAnswer(host, err)
}

// Prompt and Perform are never reached: a module has no rex.ui, and no
// client in scope to perform an action.
func (h *pluginHost) Prompt(context.Context, string, rexlua.Prompt, time.Duration) rexlua.Answer {
	panic("rex: a Lua module asked a client a question")
}

func (h *pluginHost) Perform(string, json.RawMessage) error {
	panic("rex: a Lua module performed a client's action")
}
