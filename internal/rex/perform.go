//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
)

// client.perform asks one client to perform one of its actions for
// another, and client.reply carries its answer back. A client answers
// one request at a time: the others wait in its line, up to
// maxPerformWaiting of them.

const (
	maxPerformWaiting  = 16
	defaultPerformWait = 10 * time.Second
	maxPerformWait     = 30 * time.Second
	maxReplyMessage    = 4096
)

type performIn struct {
	ClientID  string          `json:"client_id" jsonschema:"The client to ask; target.resolve finds one by its label."`
	Action    string          `json:"action" jsonschema:"An action the client declared, such as pane.split, of at most 256 bytes."`
	Args      json.RawMessage `json:"args,omitempty" jsonschema:"The action's arguments, as an object; left out when there are none."`
	Origin    string          `json:"origin,omitempty" jsonschema:"What caused the request, such as key or cli, passed on as it is; empty means api."`
	SessionID string          `json:"session_id,omitempty" jsonschema:"The session the action is for, passed on unchecked."`
	BlockID   string          `json:"block_id,omitempty" jsonschema:"The block to act on in place of the client's focused one, passed on unchecked."`
	TimeoutMS int64           `json:"timeout_ms,omitempty" jsonschema:"How long to wait for the answer once the client is asked, in milliseconds: 10000 by default, at most 30000."`
	// raw is the request as sent, which tells an empty block_id from
	// none.
	raw json.RawMessage
}

func (in *performIn) UnmarshalJSON(b []byte) error {
	type plain performIn
	in.raw = b
	return json.Unmarshal(b, (*plain)(in))
}

type performOut struct {
	Result      json.RawMessage `json:"result,omitempty" jsonschema:"What the action returned, left out when it returned null."`
	PerformedBy string          `json:"performed_by" jsonschema:"The client that performed the action, the one client_id named."`
}

type replyIn struct {
	CallID string          `json:"call_id" jsonschema:"The call_id of the event answered."`
	Result json.RawMessage `json:"result,omitempty" jsonschema:"The call's result or what the action returned; null for none. Set this or error."`
	Error  *replyError     `json:"error,omitempty" jsonschema:"Why the call failed or the action was not performed. Set this or result."`
	// raw is the request as sent, which tells a null result from none.
	raw json.RawMessage
}

func (in *replyIn) UnmarshalJSON(b []byte) error {
	type plain replyIn
	in.raw = b
	return json.Unmarshal(b, (*plain)(in))
}

type replyError struct {
	Code    string `json:"code" jsonschema:"The kind of failure, as an error code such as refused."`
	Message string `json:"message" jsonschema:"What went wrong, for people to read."`
}

type inspectIn struct {
	ClientID string `json:"client_id" jsonschema:"The client, any connected one."`
}

type inspectOut struct {
	Client  listedClient   `json:"client" jsonschema:"The client, as client.list has it."`
	Actions []clientAction `json:"actions,omitempty" jsonschema:"The actions it declared in its latest client.keymap that listed any; left out when it declared none."`
}

// clientAction is an action a client performs, as it declares it with
// client.keymap, or one of the server's.
type clientAction struct {
	Name        string          `json:"name" jsonschema:"The name bindings use for the action, such as pane.split."`
	Kind        string          `json:"kind,omitempty" jsonschema:"What performs it: client, lua or block."`
	Title       string          `json:"title,omitempty" jsonschema:"Its name for people, such as Split Pane."`
	Description string          `json:"description,omitempty" jsonschema:"A sentence on what it does."`
	Category    string          `json:"category,omitempty" jsonschema:"The group it goes in, such as Layouts."`
	Keywords    string          `json:"keywords,omitempty" jsonschema:"More words to find it by, separated by spaces."`
	Args        json.RawMessage `json:"args,omitempty" jsonschema:"A JSON Schema of its arguments, left out when it describes none."`
	Repeats     bool            `json:"repeats,omitempty" jsonschema:"Whether holding its key runs it again."`
	Source      string          `json:"source,omitempty" jsonschema:"Where it is defined, as file:line, when known."`
}

// requester is the client that sent a client.perform, as the server
// knows it.
type requester struct {
	ClientID  string     `json:"client_id"`
	Info      clientInfo `json:"info,omitzero"`
	Principal principal  `json:"principal"`
}

// performRequested asks a client to perform one of its actions.
type performRequested struct {
	CallID    string          `json:"call_id"`
	Action    string          `json:"action"`
	Args      json.RawMessage `json:"args,omitempty"`
	Origin    string          `json:"origin,omitempty"`
	SessionID string          `json:"session_id,omitempty"`
	BlockID   string          `json:"block_id,omitempty"`
	Requester requester       `json:"requester"`
}

// performed tells the watchers how a client.perform ended.
type performed struct {
	ClientID  string      `json:"client_id"`
	Action    string      `json:"action"`
	Requester requester   `json:"requester"`
	Outcome   string      `json:"outcome"`
	Error     *replyError `json:"error,omitempty"`
}

// pendingCall is a client.perform in its client's line: waiting for its
// turn, then, once callID is set, for the reply on conn.
type pendingCall struct {
	from, to *ctrl
	conn     *wsConn
	in       performIn
	wait     time.Duration
	callID   string
	timer    *time.Timer
	// result gets how the request ended, once.
	result  chan performResult
	settled bool
}

type performResult struct {
	out performOut
	err *APIError
}

func performMethods() []*method {
	return []*method{
		def("client.perform", "Ask a client to perform one of its actions, and wait for its answer.", (*Server).clientPerform).readsOnly().
			example(performIn{ClientID: "client:<uuid>", Action: "pane.split", Args: json.RawMessage(`{"direction":"right"}`), Origin: "cli"},
				performOut{PerformedBy: "client:<uuid>"}).
			note("The client hears client_perform_requested, naming the client that asked as the server knows it, and answers with client.reply.",
				"session_id and block_id go to the client unchecked, so the caller need not be attached to the session.",
				"A client answers one request at a time, in the order they came; timeout_ms counts from when a request's turn comes. A client with 16 requests already waiting, one waiting to reconnect, or one that leaves before it answers fails the call with client_unavailable.",
				"A missing client_id or action, an action of more than 256 bytes, a negative timeout_ms, or a client_id that is not a client's ID fails with bad_request; a client that is not connected with not_found.",
				"args that are not an object, or that the action's declared schema refuses, fail with bad_request. A client that declared its actions with client.keymap, but not this one, fails the call with not_supported; one that declared none is asked anyway.",
				"A client that does not answer in time fails the call with timeout; it is not told, and may still perform the action. One that answers with an error fails the call with its code and message.",
				"As the request ends, client_performed tells the connections whose event_scope is all how; a request to no connected client sends none."),
		def("client.reply", "Answer a client_perform_requested, client_call_requested or client_prompt_requested event.", (*Server).clientReply).readsOnly().asCaller().
			example(replyIn{CallID: "1", Result: json.RawMessage(`{"revision":7}`)}, struct{}{}).
			note("Send the event's call_id on the connection that heard it, with result, null when there is none, or error, never both.",
				"An action not performed answers error with not_supported, refused or internal; the client that asked gets that code and message. An empty code counts as internal, and a message of more than 4096 bytes is cut, ending with an ellipsis.",
				"A reply runs at once, never waiting behind the connection's other requests.",
				"A call_id nothing waits for, as one answered already or timed out, fails with not_found; a reply with both result and error, or neither, with bad_request."),
		def("client.inspect", "Describe one connected client, with the actions it offers.", (*Server).clientInspect).readsOnly().
			example(inspectIn{ClientID: "client:<uuid>"}, inspectOut{Client: listedClient{ClientID: "client:<uuid>", Principal: examplePrincipal(), ConnectionState: "connected"},
				Actions: []clientAction{{Name: "pane.split", Kind: "client", Title: "Split Pane"}}}).
			note("A missing client_id, or one that is not a client's ID, fails with bad_request; a client that is not connected, or has left, with not_found.",
				"client.perform asks the client to perform one of its actions."),
	}
}

// display names a client in a message: by its label, else by its name
// and version, else by its ID.
func (c *ctrl) display() string {
	switch {
	case c.label != "":
		return fmt.Sprintf("%q", c.label)
	case c.info.Name != "" || c.info.Version != "":
		return strings.TrimSpace(c.info.Name + " " + c.info.Version)
	}
	return c.id
}

// asRequester describes the client as client_perform_requested names it.
func (c *ctrl) asRequester() requester {
	l := c.listed()
	return requester{ClientID: l.ClientID, Info: l.Info, Principal: l.Principal}
}

// checkClientID refuses an ID that is not a client's.
func checkClientID(id string) error {
	if !strings.HasPrefix(id, "client:") || !validID(id) {
		return apiErr(CodeBadRequest, "client ID must start with \"client:\" and hold a UUID: %q", id)
	}
	return nil
}

// ctrlByID returns the connected client of an ID, under the server's
// lock.
func (s *Server) ctrlByID(id string) (*ctrl, error) {
	for c := range s.ctrls {
		if c.id == id {
			return c, nil
		}
	}
	return nil, apiErr(CodeNotFound, "client %s not found", id)
}

func (s *Server) clientInspect(_ *ctrl, in inspectIn) (inspectOut, error) {
	if err := checkClientID(in.ClientID); err != nil {
		return inspectOut{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.ctrlByID(in.ClientID)
	if err != nil {
		return inspectOut{}, err
	}
	return inspectOut{Client: c.listed(), Actions: c.actions}, nil
}

func (s *Server) clientPerform(c *ctrl, in performIn) (performOut, error) {
	switch {
	case in.ClientID == "":
		return performOut{}, apiErr(CodeBadRequest, "client_id is required")
	case in.Action == "":
		return performOut{}, apiErr(CodeBadRequest, "action is required")
	case len(in.Action) > 256:
		return performOut{}, apiErr(CodeBadRequest, "action must be at most 256 bytes, but it is %d bytes", len(in.Action))
	case in.TimeoutMS < 0:
		return performOut{}, apiErr(CodeBadRequest, "timeout_ms must not be negative")
	}
	if err := checkClientID(in.ClientID); err != nil {
		return performOut{}, err
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(in.raw, &fields)
	if _, ok := fields["block_id"]; ok && (!strings.HasPrefix(in.BlockID, "block:") || !validID(in.BlockID)) {
		return performOut{}, apiErr(CodeBadRequest, "block ID must start with \"block:\" and hold a UUID: %q", in.BlockID)
	}
	if _, ok := fields["session_id"]; ok && (!strings.HasPrefix(in.SessionID, "session:") || !validID(in.SessionID)) {
		return performOut{}, apiErr(CodeBadRequest, "session ID must start with \"session:\" and hold a UUID: %q", in.SessionID)
	}
	if string(in.Args) == "null" {
		in.Args = nil
	}
	wait := time.Duration(in.TimeoutMS) * time.Millisecond
	if wait == 0 {
		wait = defaultPerformWait
	}
	wait = min(wait, maxPerformWait)

	s.mu.Lock()
	target, err := s.ctrlByID(in.ClientID)
	if err != nil {
		s.mu.Unlock()
		return performOut{}, err
	}
	// From here on the request ends with client_performed.
	end := func(e *APIError) (performOut, error) {
		s.performed(c, target, in.Action, &replyError{Code: e.Code, Message: e.Msg})
		s.mu.Unlock()
		return performOut{}, e
	}
	fail := func(code, format string, args ...any) (performOut, error) {
		return end(apiErr(code, format, args...).(*APIError))
	}
	if err := checkPerformArgs(target, in.Action, in.Args); err != nil {
		return end(err.(*APIError))
	}
	switch {
	case target.conn == nil:
		return fail(CodeClientUnavailable, "%s is waiting to reconnect", target.display())
	case len(target.line) > maxPerformWaiting:
		return fail(CodeClientUnavailable, "%s is busy: %d requests are already waiting", target.display(), len(target.line)-1)
	}
	pc := &pendingCall{from: c, to: target, conn: target.conn, in: in, wait: wait, result: make(chan performResult, 1)}
	target.line = append(target.line, pc)
	if len(target.line) == 1 {
		s.ask(pc)
	}
	s.mu.Unlock()
	r := <-pc.result
	if r.err != nil {
		return performOut{}, r.err
	}
	return r.out, nil
}

// ask sends the request at the front of a client's line to the client,
// under the server's lock; its time to answer starts.
func (s *Server) ask(pc *pendingCall) {
	pc.conn.callSeq++
	pc.callID = fmt.Sprint(pc.conn.callSeq)
	pc.conn.calls[pc.callID] = pc
	in := pc.in
	p, _ := json.Marshal(performRequested{CallID: pc.callID, Action: in.Action, Args: in.Args, Origin: in.Origin,
		SessionID: in.SessionID, BlockID: in.BlockID, Requester: pc.from.asRequester()})
	pc.conn.event(Event{Type: "client_perform_requested", Payload: p}, dropped{EventType: "client_perform_requested"})
	pc.timer = time.AfterFunc(pc.wait, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.settle(pc, replyIn{}, apiErr(CodeTimeout, "%s did not answer within %v", pc.to.display(), pc.wait).(*APIError))
	})
}

// settle ends a request with the client's reply, or with err, under the
// server's lock: the watchers hear how, and the next in line is asked.
func (s *Server) settle(pc *pendingCall, r replyIn, err *APIError) {
	if pc.settled {
		return
	}
	pc.settled = true
	if pc.timer != nil {
		pc.timer.Stop()
	}
	delete(pc.conn.calls, pc.callID)
	i := slices.Index(pc.to.line, pc)
	pc.to.line = slices.Delete(pc.to.line, i, i+1)
	if err == nil && r.Error != nil {
		// The client's code goes to the caller as it is, one the server
		// does not know with status 500.
		status, ok := statusOf[r.Error.Code]
		if !ok {
			status = 500
		}
		err = &APIError{Code: r.Error.Code, Msg: r.Error.Message, Status: status}
	}
	if err != nil {
		s.performed(pc.from, pc.to, pc.in.Action, &replyError{Code: err.Code, Message: err.Msg})
		pc.result <- performResult{err: err}
	} else {
		s.performed(pc.from, pc.to, pc.in.Action, nil)
		if string(r.Result) == "null" {
			r.Result = nil
		}
		pc.result <- performResult{out: performOut{Result: r.Result, PerformedBy: pc.to.id}}
	}
	if i == 0 && len(pc.to.line) > 0 {
		s.ask(pc.to.line[0])
	}
}

// dropRequests ends the requests in a client's line that wait on a
// connection that has ended, under the server's lock: the one it was
// asked has lost its client, the others never reach it.
func (s *Server) dropRequests(c *ctrl, conn *wsConn) {
	for _, pc := range slices.Clone(c.line) {
		if pc.conn != conn {
			continue
		}
		msg := fmt.Sprintf("cannot ask %s to perform %q: the stream is closed", c.display(), pc.in.Action)
		if pc.callID != "" {
			msg = c.display() + " lost its connection before it answered"
		}
		s.settle(pc, replyIn{}, &APIError{Code: CodeClientUnavailable, Msg: msg, Status: statusOf[CodeClientUnavailable]})
	}
}

// checkPerformArgs checks a request's action and arguments against what
// the client declared, when it declared any.
func checkPerformArgs(target *ctrl, action string, args json.RawMessage) error {
	i := slices.IndexFunc(target.actions, func(a clientAction) bool { return a.Name == action })
	if target.actions != nil && i < 0 {
		return apiErr(CodeNotSupported, "%s does not offer %q", target.display(), action)
	}
	if args != nil && args[0] != '{' {
		return apiErr(CodeBadRequest, "args must be a JSON object")
	}
	if i < 0 {
		return nil
	}
	var schema jsonschema.Schema
	if target.actions[i].Args == nil || json.Unmarshal(target.actions[i].Args, &schema) != nil {
		return nil // a schema the server cannot read checks nothing
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return nil
	}
	var v any = map[string]any{}
	if args != nil {
		json.Unmarshal(args, &v)
	}
	if err := resolved.Validate(v); err != nil {
		return apiErr(CodeBadRequest, "arguments for %q: %s", action, validationMessage(err))
	}
	return nil
}

var (
	missingProperty = regexp.MustCompile(`^validating root: required: missing properties: \["([^"]*)"`)
	badProperty     = regexp.MustCompile(`^validating root: validating /properties/([^/:]*): `)
)

// validationMessage words a failed check of arguments as Rex does: the
// first property missing, or the property at fault and why.
func validationMessage(err error) string {
	m := err.Error()
	if sm := missingProperty.FindStringSubmatch(m); sm != nil {
		return fmt.Sprintf("missing required property %q", sm[1])
	}
	if sm := badProperty.FindStringSubmatch(m); sm != nil {
		return fmt.Sprintf("property %q: %s", sm[1], m[len(sm[0]):])
	}
	return m
}

// performed tells the watchers how a client.perform ended, under the
// server's lock: performed when err is nil.
func (s *Server) performed(from, to *ctrl, action string, err *replyError) {
	e := performed{ClientID: to.id, Action: action, Requester: from.asRequester(), Outcome: "performed", Error: err}
	if err != nil {
		switch err.Code {
		case CodeRefused, CodeNotSupported, CodeBadRequest:
			e.Outcome = "refused"
		case CodeTimeout:
			e.Outcome = "timeout"
		default:
			e.Outcome = "failed"
		}
	}
	s.serverEvent("client_performed", e, "all")
}

func (s *Server) clientReply(c *ctrl, in replyIn) (struct{}, error) {
	if in.CallID == "" {
		return struct{}{}, apiErr(CodeBadRequest, "call_id is required")
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(in.raw, &fields)
	_, hasResult := fields["result"]
	if hasResult == (in.Error != nil) {
		return struct{}{}, apiErr(CodeBadRequest, "the reply to call %q must set exactly one of result and error", in.CallID)
	}
	if in.Error != nil {
		if in.Error.Code == "" {
			in.Error.Code = CodeInternal
		}
		in.Error.Message = cutMessage(in.Error.Message)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var cl *pendingCall
	if c.conn != nil {
		cl = c.conn.calls[in.CallID]
	}
	if cl == nil && c.conn != nil && c.conn.prompt != nil && c.conn.promptCall == in.CallID {
		return struct{}{}, s.replyPrompt(c.conn, in)
	}
	if cl == nil && c.conn != nil && c.conn.relays[in.CallID] != nil {
		ch := c.conn.relays[in.CallID]
		delete(c.conn.relays, in.CallID)
		ch <- in
		return struct{}{}, nil
	}
	if cl == nil {
		return struct{}{}, apiErr(CodeNotFound, "no call %q is waiting for a reply: it was never made, was already answered, or timed out", in.CallID)
	}
	s.settle(cl, in, nil)
	return struct{}{}, nil
}

// cutMessage cuts a reply's message to maxReplyMessage bytes, an
// ellipsis included, at a character's start.
func cutMessage(m string) string {
	if len(m) <= maxReplyMessage {
		return m
	}
	n := maxReplyMessage - len("…")
	for n > 0 && !utf8.RuneStart(m[n]) {
		n--
	}
	return m[:n] + "…"
}
