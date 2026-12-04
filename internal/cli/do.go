package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"

	"gorex/internal/rex"
	"gorex/internal/rexlua"
)

// rex do runs an action, the server's or a client's, or a Lua script,
// which runs here in the CLI and calls the server as this client.

// doFlags are rex do's flags.
type doFlags struct {
	action, args, eval, origin string
	all, failFast, asJSON      bool
	forTime                    time.Duration
	where                      where
}

func doCmd(g *globals) *cobra.Command {
	f := &doFlags{}
	cmd := &cobra.Command{
		Use:   "do (ACTION | SCRIPT | -e CODE) [KEY=VALUE...]",
		Short: "Run an action, or a Lua script from a file, standard input or -e, with arguments in rex.args",
		RunE: func(cmd *cobra.Command, args []string) error {
			return f.run(g, cmd, args)
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&f.action, "action", "a", "", "run the action `NAME` the SCRIPT defines, after its top level")
	fl.BoolVar(&f.all, "all", false, "hear the events of every session, not only the one the script runs in")
	fl.StringVar(&f.args, "args", "", "the arguments as a `JSON` object, or @file to read one")
	fl.StringVarP(&f.where.block, "block", "b", "", "run in `BLOCK`")
	fl.StringVarP(&f.eval, "eval", "e", "", "run `CODE` as the script")
	fl.BoolVar(&f.failFast, "fail-fast", false, "end with status 1 at the first handler or timer that fails")
	fl.DurationVar(&f.forTime, "for", 0, "stop the script after `DURATION`")
	fl.BoolVar(&f.asJSON, "json", false, "print the result as indented JSON")
	fl.StringVar(&f.origin, "origin", "cli", "what the action sees as ctx.origin: key, palette, api or cli (`ORIGIN`)")
	fl.StringVarP(&f.where.session, "session", "s", "", "run in `SESSION`")
	return cmd
}

// usageError is a mistake in the command line, which ends with status 2
// and the command's use.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func (f *doFlags) run(g *globals, cmd *cobra.Command, args []string) error {
	var what string
	if f.eval == "" {
		if len(args) == 0 {
			return usageError{"name an ACTION or a SCRIPT to run, or give -e CODE"}
		}
		what, args = args[0], args[1:]
	}
	isScript := f.eval != "" || what == "-" || strings.HasSuffix(what, ".lua") || strings.Contains(what, "/")
	switch {
	case f.eval != "" && len(args) > 0 && !strings.Contains(args[0], "="):
		return usageError{"-e is the script: name no SCRIPT file as well"}
	case f.action != "" && (f.eval != "" || !isScript || what == "-"):
		return usageError{"--action runs an action of a SCRIPT file: name one"}
	case !slices.Contains([]string{"key", "palette", "api", "cli"}, f.origin):
		return usageError{fmt.Sprintf("--origin is key, palette, api or cli, not %q", f.origin)}
	}
	values, err := f.argValues(args)
	if err != nil {
		return err
	}
	var src []byte
	name := "-e"
	switch {
	case f.eval != "":
		src = []byte(f.eval)
	case what == "-":
		name = "-"
		src, err = io.ReadAll(os.Stdin)
	case isScript:
		name = what
		src, err = os.ReadFile(what)
	}
	if err != nil {
		return usageError{"reading the script: " + err.Error()}
	}
	s, err := g.connect()
	if err != nil {
		return err
	}
	defer s.Close()
	if !isScript {
		return f.runAction(s, cmd.OutOrStdout(), what, values)
	}
	return f.runScript(s, cmd, name, src, values)
}

// argValues are the arguments, from --args or KEY=VALUE, as raw JSON
// values by name: a value that reads as JSON is that value, null leaving
// the argument out, and any other is a string.
func (f *doFlags) argValues(args []string) (map[string]json.RawMessage, error) {
	values := map[string]json.RawMessage{}
	if f.args != "" {
		if len(args) > 0 {
			return nil, usageError{"give the arguments with --args or as KEY=VALUE, not both"}
		}
		text := []byte(f.args)
		if file, ok := strings.CutPrefix(f.args, "@"); ok {
			var err error
			if text, err = os.ReadFile(file); err != nil {
				return nil, usageError{"reading --args: " + err.Error()}
			}
		}
		var v any
		if err := json.Unmarshal(text, &v); err != nil {
			return nil, usageError{"--args is not JSON"}
		}
		if _, ok := v.(map[string]any); !ok {
			return nil, usageError{"--args is a JSON object"}
		}
		json.Unmarshal(text, &values)
		return values, nil
	}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok || k == "" {
			return nil, usageError{fmt.Sprintf("argument %q is not KEY=VALUE", a)}
		}
		raw := json.RawMessage(v)
		if !json.Valid(raw) || strings.TrimSpace(v) == "" {
			raw, _ = json.Marshal(v)
		}
		if string(raw) == "null" {
			continue
		}
		values[k] = raw
	}
	return values, nil
}

// place is the session and block rex do runs in: -b's or -s's, else the
// terminal's, else none.
func (f *doFlags) place(s *conn) (rexlua.Scope, error) {
	var t []found
	var err error
	switch {
	case f.where.block != "":
		t, err = s.resolve([]string{"block"}, f.where.scope(), f.where.block)
	case f.where.session != "":
		if t, err = s.resolve([]string{"session"}, nil, f.where.session); err == nil {
			return rexlua.Scope{SessionID: t[0].SessionID}, nil
		}
	case strings.HasPrefix(os.Getenv("REX_BLOCK"), "block:"):
		t, err = s.resolve([]string{"block"}, nil, "")
	case strings.HasPrefix(os.Getenv("REX_SESSION"), "session:"):
		if t, err = s.resolve([]string{"session"}, nil, ""); err == nil {
			return rexlua.Scope{SessionID: t[0].SessionID}, nil
		}
	default:
		return rexlua.Scope{}, nil
	}
	if err != nil {
		return rexlua.Scope{}, err
	}
	return rexlua.Scope{SessionID: t[0].SessionID, BlockID: t[0].BlockID}, nil
}

// serverAction is one of the server's actions, as client.keymap lists it.
type serverAction struct {
	Name string          `json:"name"`
	Kind string          `json:"kind"`
	Args json.RawMessage `json:"args"`
}

// runAction runs the server's action name, else asks a client to
// perform one of its own.
func (f *doFlags) runAction(s *conn, w io.Writer, name string, values map[string]json.RawMessage) error {
	var km struct {
		Actions []serverAction `json:"actions"`
	}
	if err := s.call("client.keymap", map[string]any{}, &km); err != nil {
		return err
	}
	i := slices.IndexFunc(km.Actions, func(a serverAction) bool { return a.Name == name })
	if i < 0 {
		if !strings.Contains(name, ".") {
			return fail(exitFailed, "no action is named %q: rex actions lists them", name)
		}
		args, err := typedArgs(name, nil, values, f.args != "")
		if err != nil {
			return err
		}
		scope, err := f.place(s)
		if err != nil {
			return err
		}
		res, err := s.perform(name, args, scope, f.origin)
		if err != nil {
			return err
		}
		return f.print(w, res)
	}
	a := km.Actions[i]
	args, err := typedArgs(name, a.Args, values, f.args != "")
	if err != nil {
		return err
	}
	var scope rexlua.Scope
	if a.Kind == "block" {
		if a.Args == nil && args != nil {
			return usageError{fmt.Sprintf("%s takes no arguments", name)}
		}
		t, err := s.resolve([]string{"block"}, f.where.scope(), f.where.block)
		if err != nil {
			return err
		}
		scope = rexlua.Scope{SessionID: t[0].SessionID, BlockID: t[0].BlockID}
	} else if scope, err = f.place(s); err != nil {
		return err
	}
	if scope.SessionID != "" {
		if err := s.attach(scope.SessionID); err != nil {
			return err
		}
	}
	in := map[string]any{"action": name, "origin": f.origin}
	if args != nil {
		in["args"] = args
	}
	if scope.SessionID != "" {
		in["session_id"] = scope.SessionID
	}
	if scope.BlockID != "" {
		in["block_id"] = scope.BlockID
	}
	var out struct {
		Result        json.RawMessage `json:"result"`
		ClientActions []rexlua.Queued `json:"client_actions"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.g.timeout+30*time.Second)
	defer cancel()
	err = s.CallContext(ctx, "client.action", in, &out)
	var api *rex.APIError
	switch {
	case errors.As(err, &api) && api.Code == rex.CodeBadRequest:
		return fail(exitUsage, "%s", api.Msg)
	case errors.As(err, &api) && api.Status == 404:
		return fail(exitTarget, "%s", api.Msg)
	case errors.As(err, &api):
		return fail(exitFailed, "%s", api.Msg)
	case err != nil:
		return fail(exitFailed, "%v", err)
	}
	if err := f.print(w, out.Result); err != nil {
		return err
	}
	return s.performQueued(name, out.ClientActions, scope, f.origin)
}

// typedArgs are an action's arguments, as its schema types them: a
// string argument keeps its text, and one the schema has no room for, or
// of the wrong type, is a mistake in the command line.
func typedArgs(name string, schema json.RawMessage, values map[string]json.RawMessage, fromJSON bool) (map[string]json.RawMessage, error) {
	if len(values) == 0 {
		return nil, nil
	}
	if fromJSON {
		return values, nil
	}
	var s struct {
		Properties           map[string]struct{ Type any } `json:"properties"`
		AdditionalProperties *bool                         `json:"additionalProperties"`
	}
	if schema == nil || json.Unmarshal(schema, &s) != nil {
		return values, nil
	}
	closed := s.AdditionalProperties == nil || !*s.AdditionalProperties
	for k, v := range values {
		p, ok := s.Properties[k]
		if !ok {
			if closed {
				return nil, usageError{fmt.Sprintf("%s has no argument %q; it takes %s", name, k, action{Args: schema}.argNames())}
			}
			continue
		}
		typ, _ := p.Type.(string)
		var got any
		json.Unmarshal(v, &got)
		switch typ {
		case "string":
			if _, isString := got.(string); !isString {
				values[k], _ = json.Marshal(string(v))
			}
		case "number", "integer":
			if n, isNumber := got.(float64); !isNumber || typ == "integer" && n != float64(int64(n)) {
				return nil, usageError{fmt.Sprintf("%s is a %s, not %s", k, typ, v)}
			}
		case "boolean":
			if _, isBool := got.(bool); !isBool {
				return nil, usageError{fmt.Sprintf("%s is true or false, not %s", k, v)}
			}
		}
	}
	return values, nil
}

// print writes a result, compact or with --json indented, and nothing
// when there is none.
func (f *doFlags) print(w io.Writer, res json.RawMessage) error {
	if len(res) == 0 || string(res) == "null" {
		return nil
	}
	var v any
	if err := json.Unmarshal(res, &v); err != nil {
		return err
	}
	var b []byte
	if f.asJSON {
		b, _ = json.MarshalIndent(v, "", "  ")
	} else {
		b, _ = json.Marshal(v)
	}
	_, err := fmt.Fprintf(w, "%s\n", b)
	return err
}

// performer is the client that performs a client's actions: -C's or
// REX_CLIENT's, else the app that connected last.
// shortcut: which app Rex's CLI picks when several are connected is
// unprobed; the last to connect is a guess that holds for one.
func (s *conn) performer() (clientInfo, error) {
	var list struct {
		Clients []clientInfo `json:"clients"`
	}
	if err := s.call("client.list", map[string]any{}, &list); err != nil {
		return clientInfo{}, err
	}
	query := cmpOr(s.g.client, os.Getenv("REX_CLIENT"))
	if query != "" {
		t, err := s.resolve([]string{"client"}, nil, query)
		if err != nil {
			return clientInfo{}, err
		}
		for _, c := range list.Clients {
			if c.ClientID == t[0].ClientID {
				return c, nil
			}
		}
	}
	var app *clientInfo
	for i, c := range list.Clients {
		if c.Info.Kind == "app" && (app == nil || c.ConnectedAt >= app.ConnectedAt) {
			app = &list.Clients[i]
		}
	}
	if app == nil {
		return clientInfo{}, fail(exitFailed, "no app is connected to perform a client's action")
	}
	return *app, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// perform asks a client to perform its action, for scope, and returns
// what it returned.
func (s *conn) perform(name string, args any, scope rexlua.Scope, origin string) (json.RawMessage, error) {
	c, err := s.performer()
	if err != nil {
		return nil, err
	}
	in := map[string]any{"client_id": c.ClientID, "action": name, "origin": origin, "timeout_ms": s.g.timeout.Milliseconds()}
	if args != nil {
		in["args"] = args
	}
	if scope.SessionID != "" {
		in["session_id"] = scope.SessionID
	}
	if scope.BlockID != "" {
		in["block_id"] = scope.BlockID
	}
	var out struct {
		Result json.RawMessage `json:"result"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.g.timeout+5*time.Second)
	defer cancel()
	err = s.CallContext(ctx, "client.perform", in, &out)
	var api *rex.APIError
	switch {
	case errors.As(err, &api) && api.Code == rex.CodeTimeout:
		who := strings.TrimSpace(c.Info.Name + " " + c.Info.Version)
		return nil, fail(exitFailed, "%s did not answer within %s; the action may still run.", who, s.g.timeout)
	case errors.As(err, &api):
		return nil, fail(exitFailed, "%s (%s)", api.Msg, api.Code)
	case err != nil:
		return nil, fail(exitFailed, "%v", err)
	}
	return out.Result, nil
}

// performQueued performs the client actions the action name queued, in
// order, stopping at the first that fails.
func (s *conn) performQueued(name string, queued []rexlua.Queued, scope rexlua.Scope, origin string) error {
	for i, q := range queued {
		var args any
		if q.Args != nil {
			args = q.Args
		}
		if _, err := s.perform(q.Action, args, scope, origin); err != nil {
			return fail(exitFailed, "%s ran, but client action %d of %d, %s, failed: %v", name, i+1, len(queued), q.Action, err)
		}
	}
	return nil
}

// runScript runs a script here, as this client: its top level, then
// its handlers and timers, or with --action one of its actions.
func (f *doFlags) runScript(s *conn, cmd *cobra.Command, name string, src []byte, values map[string]json.RawMessage) error {
	scope, err := f.place(s)
	if err != nil {
		return err
	}
	label := ""
	switch {
	case scope.SessionID != "" && !f.all:
		var out struct {
			View struct {
				Label string `json:"label"`
			} `json:"view"`
		}
		if err := s.call("session.attach", map[string]any{"session_id": scope.SessionID}, &out); err != nil {
			return err
		}
		label = out.View.Label
	default:
		if scope.SessionID != "" {
			if err := s.attach(scope.SessionID); err != nil {
				return err
			}
		}
		if err := s.call("session.attach_all", map[string]any{"event_scope": "all"}, nil); err != nil {
			return err
		}
	}
	args, _ := json.Marshal(values)
	dir := "."
	if name != "-e" && name != "-" {
		dir = filepath.Dir(name)
	}
	host := &cliHost{s: s, scope: scope, origin: f.origin}
	sc := rexlua.NewScript(rexlua.ScriptOptions{Source: src, Name: name, Dir: dir, Args: args, SessionID: scope.SessionID, BlockID: scope.BlockID,
		Host: host, Err: cmd.ErrOrStderr(), FailFast: f.failFast})
	defer sc.Close()
	s.OnEvent(func(e rex.Event) {
		if ev, ok := scriptEvent(e, scope.SessionID, f.all); ok {
			sc.Deliver(ev)
		}
	})
	res, err := sc.Run()
	if err != nil {
		return scriptEnd(err)
	}
	w := cmd.OutOrStdout()
	if f.action != "" {
		if !slices.Contains(sc.Actions(), f.action) {
			return fail(exitTarget, "%s defines no action %q; it defines %s", name, f.action, strings.Join(sc.Actions(), ", "))
		}
		res, err := sc.Act(f.action, args, actionOrigin(f.origin))
		if err != nil {
			return scriptEnd(err)
		}
		return f.print(w, res)
	}
	if err := f.print(w, res); err != nil {
		return err
	}
	e := cmd.ErrOrStderr()
	switch n, t := sc.Handlers(), sc.Timers(); {
	case n > 0 && label != "":
		fmt.Fprintf(e, "listening: %s, session %s; Ctrl-C to stop\n", plural(n, "handler"), label)
	case n > 0:
		fmt.Fprintf(e, "listening: %s, every session; Ctrl-C to stop\n", plural(n, "handler"))
	case t > 0:
		fmt.Fprintf(e, "running: %s; Ctrl-C to stop\n", plural(t, "timer"))
	default:
		return nil
	}
	end := make(chan struct{})
	go func() {
		var timeUp <-chan time.Time
		if f.forTime > 0 {
			timeUp = time.After(f.forTime)
		}
		select {
		case <-timeUp:
		case <-s.Closed():
		}
		close(end)
	}()
	if code := sc.Serve(end); code != 0 {
		return &exitError{code: code, quiet: true}
	}
	return nil
}

// actionOrigin is what an action sees as ctx.origin for --origin: cli is
// api to it.
func actionOrigin(origin string) string {
	if origin == "cli" {
		return "api"
	}
	return origin
}

// scriptEnd is how rex do ends for a script that failed or stopped.
func scriptEnd(err error) error {
	var stopped *rexlua.Stopped
	if errors.As(err, &stopped) {
		if stopped.Err != nil {
			return fail(stopped.Code, "%v", stopped.Err)
		}
		if stopped.Code == 0 {
			return nil
		}
		return &exitError{code: stopped.Code, quiet: true}
	}
	return fail(exitFailed, "%v", err)
}

// plural is n things, as 1 handler or 2 handlers.
func plural(n int, thing string) string {
	if n == 1 {
		return "1 " + thing
	}
	return fmt.Sprintf("%d %ss", n, thing)
}

// scriptEvent is an event as a script's handlers have it, when it is one
// they hear: a session's event, by its type, a block's, by its full and
// short names and as block_event, or the server's, by its type. The end
// of the session the script hears is its last.
// shortcut: a block's event's ev is guessed from a session event's, as no
// block event Rex sends was seen in a probe; check it with a terminal's
// bell or pwd_changed.
func scriptEvent(e rex.Event, session string, all bool) (rexlua.Event, bool) {
	fields := map[string]json.RawMessage{}
	ev := rexlua.Event{Names: []string{e.Type}}
	payload, source := e.Payload, "server"
	if e.Type == "session_event" {
		var se rex.SessionEvent
		if json.Unmarshal(e.Payload, &se) != nil {
			return rexlua.Event{}, false
		}
		ev.Names, ev.SessionID, payload, source = []string{se.Event.Type}, se.SessionID, se.Event.Payload, "session"
		fields["session_id"], _ = json.Marshal(se.SessionID)
		if se.Event.Type == "block_event" {
			var be struct {
				BlockID string          `json:"block_id"`
				Creator string          `json:"creator_name"`
				Name    string          `json:"name"`
				Payload json.RawMessage `json:"payload"`
			}
			json.Unmarshal(payload, &be)
			full := be.Creator + "." + be.Name
			ev.Names = []string{full, "block_event"}
			if short, ok := strings.CutPrefix(full, "com.superlogical."); ok {
				ev.Names = append(ev.Names, short)
			}
			ev.BlockID, payload, source = be.BlockID, be.Payload, "block"
			fields["block_id"], _ = json.Marshal(be.BlockID)
			fields["name"], _ = json.Marshal(be.Name)
		}
	}
	if e.Type == "session_destroyed" {
		var p struct {
			SessionID string `json:"session_id"`
		}
		json.Unmarshal(e.Payload, &p)
		ev.SessionID = p.SessionID
		ev.Last = !all && session != "" && p.SessionID == session
	}
	var own map[string]json.RawMessage
	if json.Unmarshal(payload, &own) == nil {
		for k, v := range own {
			if _, set := fields[k]; !set {
				fields[k] = v
			}
		}
	}
	if len(payload) > 0 {
		fields["payload"] = payload
	}
	fields["type"], _ = json.Marshal(ev.Names[0])
	fields["source"], _ = json.Marshal(source)
	ev.Fields, _ = json.Marshal(fields)
	return ev, true
}

// cliHost is what a script's calls reach: the server, over the CLI's
// connection, as this client.
type cliHost struct {
	s      *conn
	scope  rexlua.Scope
	origin string
	calls  atomic.Int64
}

// Call calls a method, a failure reported as Rex's CLI reports one: the
// request, the server's message, its status and its code.
func (h *cliHost) Call(method string, args json.RawMessage) (json.RawMessage, error) {
	n := h.calls.Add(1)
	var out json.RawMessage
	ctx, cancel := context.WithTimeout(context.Background(), h.s.g.timeout)
	defer cancel()
	err := h.s.CallContext(ctx, method, args, &out)
	var api *rex.APIError
	switch {
	case errors.As(err, &api):
		return nil, fmt.Errorf("stream response \"control-%d\" failed: %s (status=%d code=%s)", n, api.Msg, api.Status, api.Code)
	case err != nil:
		return nil, err
	}
	return out, nil
}

// Invoke runs an action of the server's with client.action, then the
// client actions it queued.
func (h *cliHost) Invoke(name string, args json.RawMessage, scope rexlua.Scope) (json.RawMessage, error) {
	in := map[string]any{"action": name, "args": args}
	if scope.SessionID != "" {
		in["session_id"] = scope.SessionID
	}
	if scope.BlockID != "" {
		in["block_id"] = scope.BlockID
	}
	var out struct {
		Result        json.RawMessage `json:"result"`
		ClientActions []rexlua.Queued `json:"client_actions"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), h.s.g.timeout+30*time.Second)
	defer cancel()
	err := h.s.CallContext(ctx, "client.action", in, &out)
	var api *rex.APIError
	switch {
	case errors.As(err, &api):
		return nil, errors.New(api.Msg)
	case err != nil:
		return nil, err
	}
	if err := h.s.performQueued(name, out.ClientActions, scope, "api"); err != nil {
		return nil, errors.New(err.(*exitError).msg)
	}
	return out.Result, nil
}

// Perform asks a client to perform its action at once.
func (h *cliHost) Perform(action string, args json.RawMessage) error {
	var a any
	if args != nil {
		a = args
	}
	_, err := h.s.perform(action, a, h.scope, "api")
	var e *exitError
	if errors.As(err, &e) {
		return errors.New(e.msg)
	}
	return err
}
