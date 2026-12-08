//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"sync"
	"time"
)

// idempotent are the methods that take an idempotency_key.
var idempotent = map[string]bool{
	"session.create": true, "session.new_window": true, "session.new_split": true, "session.new_block": true, "session.new_layer": true,
}

// shortcut: Rex keeps a key "a short time" and says no more; GoRex keeps
// one ten minutes. Probe a throwaway Rex over hours if a client retries
// later than that.
const idempotencyTTL = 10 * time.Minute

// idempotency holds the calls made with an idempotency_key, by principal,
// method and key, so that a repeat makes nothing and gets the first
// answer, as in Rex: whichever connection calls again, with whatever
// arguments, while the first still runs too, and after what it made has
// gone.
type idempotency struct {
	mu    sync.Mutex
	calls map[string]*keyedCall
}

// keyedCall is a call made with a key: done closes once it has answered,
// with out, or failed, which leaves the key free again.
type keyedCall struct {
	done chan struct{}
	out  json.RawMessage
	err  error
	at   time.Time
}

// checkKey refuses a call of the method name whose idempotency_key is
// not a string, as Rex does before it reads the rest.
func checkKey(name string, params json.RawMessage) error {
	var in struct {
		Key any `json:"idempotency_key"`
	}
	if !idempotent[name] || json.Unmarshal(params, &in) != nil {
		return nil
	}
	if _, ok := in.Key.(string); in.Key != nil && !ok {
		return apiErr(CodeBadRequest, "netapi: decoding args for %q: idempotency_key must be a string", name)
	}
	return nil
}

// once runs run for c's call of m, unless the call carries a key an
// earlier one made, in which case it answers as that one did.
func (s *Server) once(c *ctrl, m *method, params json.RawMessage, run func() (any, error)) (any, error) {
	var in struct {
		Key string `json:"idempotency_key"`
	}
	json.Unmarshal(params, &in)
	if !idempotent[m.name] || in.Key == "" {
		return run()
	}
	if len(in.Key) > 128 {
		return nil, apiErr(CodeBadRequest, "idempotency_key is %d bytes, and the limit is 128", len(in.Key))
	}
	id := c.principal.key() + "\x00" + m.name + "\x00" + in.Key
	k := &s.idempotency
	k.mu.Lock()
	for key, call := range k.calls {
		if !call.at.IsZero() && time.Since(call.at) > idempotencyTTL {
			delete(k.calls, key)
		}
	}
	if call, ok := k.calls[id]; ok {
		k.mu.Unlock()
		<-call.done
		if call.err != nil {
			return s.once(c, m, params, run)
		}
		return call.out, nil
	}
	if k.calls == nil {
		k.calls = map[string]*keyedCall{}
	}
	call := &keyedCall{done: make(chan struct{})}
	k.calls[id] = call
	k.mu.Unlock()
	out, err := run()
	if err == nil {
		call.out, err = json.Marshal(out)
	}
	k.mu.Lock()
	call.err, call.at = err, time.Now()
	if err != nil {
		delete(k.calls, id)
	}
	k.mu.Unlock()
	close(call.done)
	if err != nil {
		return nil, err
	}
	return call.out, nil
}
