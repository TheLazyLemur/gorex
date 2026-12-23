//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/base64"
	"errors"
	"time"

	"github.com/coder/websocket"
)

// A scenario's audio steps open a data connection to an audio block's
// audio data ref: audio.open asks data.connect for a ticket for
// subprotocol, opens the connection, and gives how it was rejected, or
// how it closed within a second of its WELCOME, or that it is still
// open; audio.read waits for an open one to close.
type audioConns map[string]*audioConn

type audioConn struct {
	ws     *websocket.Conn
	closed chan map[string]any
}

func (as audioConns) close() {
	for _, a := range as {
		a.ws.CloseNow()
	}
}

func (as audioConns) call(c *Client, method string, args map[string]any) (any, error) {
	block, _ := args["block_id"].(string)
	if method == "audio.read" {
		a := as[c.ID+block]
		if a == nil {
			return nil, errors.New("no audio connection of " + block + " is open")
		}
		delete(as, c.ID+block)
		return a.wait(5 * time.Second), nil
	}
	sub, _ := args["subprotocol"].(string)
	var tk struct {
		Ticket string `json:"ticket"`
	}
	if err := c.Call("data.connect", map[string]any{"session_id": args["session_id"], "block_id": block, "data_ref_id": "audio", "subprotocol": sub}, &tk); err != nil {
		return nil, err
	}
	raw, _ := base64.RawURLEncoding.DecodeString(tk.Ticket)
	ws, _, _, err := c.dialDataOf(sub, append([]byte{msgHello}, raw...))
	if re := (*rejectError)(nil); errors.As(err, &re) {
		return map[string]any{"rejected": int(re.reason)}, nil
	}
	if err != nil {
		return nil, err
	}
	a := &audioConn{ws: ws, closed: make(chan map[string]any, 1)}
	go func() {
		for {
			if _, _, err := ws.Read(context.Background()); err != nil {
				ce := websocket.CloseError{}
				errors.As(err, &ce)
				a.closed <- map[string]any{"closed": int(ce.Code), "reason": ce.Reason}
				return
			}
		}
	}()
	res := a.wait(time.Second)
	if res["open"] == true {
		as[c.ID+block] = a
	}
	return res, nil
}

// wait waits d for the connection to close.
func (a *audioConn) wait(d time.Duration) map[string]any {
	select {
	case r := <-a.closed:
		return r
	case <-time.After(d):
		return map[string]any{"open": true}
	}
}

// audioStatusCall is a com.superlogical.audio status call on a block of
// session#1, with more arguments.
func audioStatusCall(block, more string) call {
	return call{actor, AudioCreator + ".status", `{"session_id":"session#1","block_id":"` + block + `"` + more + `}`}
}

// audioOpen opens conn's audio stream of a block of session#1 with a
// subprotocol.
func audioOpen(conn int, block, sub string) call {
	return call{conn, "audio.open", `{"session_id":"session#1","block_id":"` + block + `","subprotocol":"` + sub + `"}`}
}

// audioScenario checks the audio blocks as a server with no Rex
// Microphone or Rex Speaker device has them: made detached and in a
// layout, their options, the status of each flavor and as the owner
// changes, the status_changed events, and how each stream ends, for
// the owner, for another client, and with a subprotocol not the
// flavor's.
var audioScenario = scenario{"audio blocks", []call{
	{actor, "session.new_block", `{"session_id":"session#1","flavor":"` + MicrophoneFlavor + `"}`},
	{actor, "session.new_block", `{"session_id":"session#1","flavor":"` + SpeakerFlavor + `","options":{}}`},
	{actor, "session.new_block", `{"session_id":"session#1","flavor":"` + SpeakerFlavor + `","options":{"bogus":1},"label":"mine"}`},
	{actor, "session.new_block", `{"session_id":"session#1","flavor":"` + SpeakerFlavor + `","options":[]}`},
	audioStatusCall("block#1", `,"args":{}`),
	audioStatusCall("block#2", `,"args":{"bogus":1}`),
	audioStatusCall("block#2", ``),
	{actor, AudioCreator + ".bogus", `{"session_id":"session#1","block_id":"block#1","args":{}}`},
	{actor, "session.describe_block", `{"session_id":"session#1","block_id":"block#1"}`},
	audioOpen(actor, "block#1", microphoneProtocol),
	audioOpen(actor, "block#2", speakerProtocol),
	audioOpen(actor, "block#2", speaker24kProtocol),
	audioOpen(actor, "block#1", speakerProtocol),
	audioOpen(observer, "block#1", microphoneProtocol),
	{actor, "session.disown_block", `{"session_id":"session#1","block_ids":["block#1"]}`},
	audioStatusCall("block#1", `,"args":{}`),
	{observer, "session.own_block", `{"session_id":"session#1","block_ids":["block#1"]}`},
	audioStatusCall("block#1", `,"args":{}`),
	audioOpen(observer, "block#1", microphoneProtocol),
	{actor, "events.block settled", `{}`},
	{actor, "session.new_window", `{"session_id":"session#1","layout":{"block":{"flavor":"` + MicrophoneFlavor + `"}}}`},
	audioStatusCall("block#4", `,"args":{}`),
	{actor, "session.list_blocks", `{"session_id":"session#1"}`},
	{actor, "block.close", `{"session_id":"session#1","block_id":"block#1"}`},
}}

func init() { scenarios = append(scenarios, audioScenario) }
