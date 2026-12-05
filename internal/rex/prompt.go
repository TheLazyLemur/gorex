//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"gorex/internal/rexlua"
)

// A question an action's rex.ui asks goes to every connected app not
// already showing one, as client_prompt_requested, each with its own
// call_id. The first answer, a cancel among them, ends it everywhere,
// client_prompt_ended telling the apps that still show it; an app that
// answers with an error takes itself out, as one whose connection ends
// does, and when none is left the action hears why.

type promptRequested struct {
	CallID    string        `json:"call_id"`
	Action    string        `json:"action,omitempty"`
	Prompt    rexlua.Prompt `json:"prompt"`
	TimeoutMS int64         `json:"timeout_ms"`
}

type promptEnded struct {
	CallID string `json:"call_id"`
	Reason string `json:"reason"`
}

// openPrompt is a question waiting for an answer.
type openPrompt struct {
	prompt rexlua.Prompt
	// shown are the connections that show it, with its call_id on each.
	shown map[*wsConn]string
	// failure is what the first app that could not show it said, and
	// left whether an app's connection ended while it showed it.
	failure string
	failed  bool
	left    bool
	ended   bool
	// answer gets how it ended, once.
	answer chan rexlua.Answer
}

// prompt asks the apps p for an action, for timeout at most, until ctx
// ends or asker, the connection that asked for the action, does, and
// returns how it ended. Once the apps are asked, free frees asker's line
// of requests.
func (s *Server) prompt(ctx context.Context, asker *wsConn, free func(), action string, p rexlua.Prompt, timeout time.Duration) rexlua.Answer {
	op := &openPrompt{prompt: p, shown: map[*wsConn]string{}, answer: make(chan rexlua.Answer, 1)}
	s.mu.Lock()
	busy, older := false, false
	for c := range s.ctrls {
		switch conn := c.conn; {
		case c.info.Kind != "app" || conn == nil:
		case conn.rev < since["client_prompt_requested"]:
			older = true // an app that cannot hear the question, as one that cannot show it
		case conn.prompt != nil:
			busy = true
		default:
			conn.callSeq++
			conn.prompt, conn.promptCall = op, fmt.Sprint(conn.callSeq)
			op.shown[conn] = conn.promptCall
		}
	}
	for conn, id := range op.shown {
		b, _ := json.Marshal(promptRequested{CallID: id, Action: action, Prompt: p, TimeoutMS: timeout.Milliseconds()})
		conn.event(Event{Type: "client_prompt_requested", Payload: b}, dropped{EventType: "client_prompt_requested"})
	}
	asked := len(op.shown)
	s.mu.Unlock()
	switch {
	case asked == 0 && busy:
		return rexlua.Answer{Reason: "busy"}
	case asked == 0 && older:
		return rexlua.Answer{Reason: "unsupported"}
	case asked == 0:
		return rexlua.Answer{Reason: "no_client"}
	}
	if free != nil {
		free()
	}
	var askerDone <-chan struct{}
	if asker != nil {
		askerDone = asker.done
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	reason := "cancelled"
	select {
	case a := <-op.answer:
		return a
	case <-timer.C:
		reason = "timeout"
	case <-ctx.Done():
	case <-askerDone:
	}
	s.mu.Lock()
	s.endPrompt(op, reason, nil, rexlua.Answer{Reason: reason})
	s.mu.Unlock()
	return <-op.answer
}

// endPrompt ends a question with a, under the server's lock, unless it
// has ended: the connections that show it, but except, hear why.
func (s *Server) endPrompt(op *openPrompt, reason string, except *wsConn, a rexlua.Answer) {
	if op.ended {
		return
	}
	op.ended = true
	for conn, id := range op.shown {
		conn.prompt, conn.promptCall = nil, ""
		if conn != except {
			b, _ := json.Marshal(promptEnded{CallID: id, Reason: reason})
			conn.event(Event{Type: "client_prompt_ended", Payload: b}, dropped{EventType: "client_prompt_ended"})
		}
	}
	op.answer <- a
}

// leavePrompt takes a connection out of the question it shows, under
// the server's lock: because the app could not show it, as e says, or,
// with e nil, because its connection ended. The question ends when no
// app is left to show it: failed when an app could not show it,
// no_client when an app left, unsupported when every one said so.
func (s *Server) leavePrompt(conn *wsConn, e *replyError) {
	op := conn.prompt
	delete(op.shown, conn)
	conn.prompt, conn.promptCall = nil, ""
	switch {
	case e == nil:
		op.left = true
	case e.Code != CodeNotSupported && !op.failed:
		op.failed, op.failure = true, e.Message
	}
	if len(op.shown) > 0 {
		return
	}
	a := rexlua.Answer{Reason: "unsupported"}
	switch {
	case op.failed:
		a = rexlua.Answer{Reason: "failed", Message: op.failure}
	case op.left:
		a.Reason = "no_client"
	}
	s.endPrompt(op, "", nil, a)
}

// replyPrompt takes an app's client.reply to the question its connection
// shows, under the server's lock. An answer the question does not take
// fails with bad_request and leaves it waiting.
func (s *Server) replyPrompt(conn *wsConn, in replyIn) error {
	if in.Error != nil {
		s.leavePrompt(conn, in.Error)
		return nil
	}
	op := conn.prompt
	a, why := promptAnswer(op.prompt, in.Result)
	if why != "" {
		return apiErr(CodeBadRequest, "call %q: the answer does not fit the question: %s", in.CallID, why)
	}
	reason := "answered"
	s.endPrompt(op, reason, conn, a)
	return nil
}

// promptAnswer reads an app's result for a question, or says why the
// question does not take it.
func promptAnswer(p rexlua.Prompt, raw json.RawMessage) (rexlua.Answer, string) {
	var r struct {
		Text      *string   `json:"text"`
		IDs       *[]string `json:"ids"`
		Cancelled *bool     `json:"cancelled"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return rexlua.Answer{}, "a result is an object of text, ids or cancelled: " + err.Error()
	}
	cancelled, hasText, hasIDs := r.Cancelled != nil && *r.Cancelled, r.Text != nil, r.IDs != nil && *r.IDs != nil
	set := 0
	for _, b := range []bool{cancelled, hasText, hasIDs} {
		if b {
			set++
		}
	}
	switch {
	case cancelled && set > 1:
		return rexlua.Answer{}, "cancelled comes without text or ids"
	case set != 1:
		return rexlua.Answer{}, "set one of text, ids and cancelled"
	case cancelled:
		return rexlua.Answer{Reason: "cancelled"}, ""
	case hasText && p.Kind == "pick" && !p.AllowOther:
		return rexlua.Answer{}, "it is answered with ids, not text"
	case hasText:
		return rexlua.Answer{Text: r.Text}, ""
	case p.Kind != "pick":
		return rexlua.Answer{}, "it is answered with text, not ids"
	case !p.Multiple && len(*r.IDs) != 1:
		return rexlua.Answer{}, fmt.Sprintf("it takes one id, not %d", len(*r.IDs))
	}
	for i, id := range *r.IDs {
		if !slices.ContainsFunc(p.Items, func(it rexlua.PromptItem) bool { return it.ID == id }) {
			return rexlua.Answer{}, fmt.Sprintf("no item has the id %q", id)
		}
		if slices.Contains((*r.IDs)[:i], id) {
			return rexlua.Answer{}, fmt.Sprintf("the id %q comes more than once", id)
		}
	}
	return rexlua.Answer{IDs: *r.IDs}, ""
}
