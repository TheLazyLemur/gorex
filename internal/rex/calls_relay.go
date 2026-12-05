package rex

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// relayWait is how long a configuration file action waits for its
// client to make a call on another server.
const relayWait = 10 * time.Second

// callRequested is client_call_requested's payload.
type callRequested struct {
	CallID string          `json:"call_id"`
	Server string          `json:"server"`
	Method string          `json:"method"`
	Args   json.RawMessage `json:"args,omitempty"`
}

// relay asks a connection's client to call a method on the server it
// knows by id, for a configuration file action it started, and returns
// the result it replies with, or the message of its error.
func (s *Server) relay(conn *wsConn, id, method string, args json.RawMessage) (json.RawMessage, error) {
	ch := make(chan replyIn, 1)
	s.mu.Lock()
	conn.callSeq++
	call := fmt.Sprint(conn.callSeq)
	if conn.relays == nil {
		conn.relays = map[string]chan replyIn{}
	}
	conn.relays[call] = ch
	p, _ := json.Marshal(callRequested{CallID: call, Server: id, Method: method, Args: args})
	conn.event(Event{Type: "client_call_requested", Payload: p}, dropped{EventType: "client_call_requested"})
	s.mu.Unlock()
	select {
	case r := <-ch:
		if r.Error != nil {
			return nil, errors.New(r.Error.Message)
		}
		return r.Result, nil
	case <-time.After(relayWait):
		s.mu.Lock()
		delete(conn.relays, call)
		s.mu.Unlock()
		return nil, fmt.Errorf("the client did not make the call to %s within %v", method, relayWait)
	}
}
