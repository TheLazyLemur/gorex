package main

import (
	"context"
	"log"
	"time"

	"github.com/egoist/mygo/plugins/terminal"
	"go.mitchellh.com/libghostty"

	"gorex/internal/rex"
)

// input sends a pane's block what is typed, pasted, clicked, scrolled or
// focused in its terminal as block.event, as Rex's app does, after the
// keys, actions and other ordered calls before it: the server runs them
// in the order they arrive, and encodes each as the block's program asks.
// The terminal hands it over on the UI's goroutine, where its turn is
// taken.
func (a *App) input(p *Pane, e terminal.Event) {
	if e.Type == "paste" {
		if first, rest := rex.CutPaste(e.Text); rest != "" {
			e.Text = first
			a.input(p, e)
			e.Text = rest
			a.input(p, e)
			return
		}
	}
	p.lastInput.Store(time.Now().UnixNano())
	in := map[string]any{"session_id": a.session, "block_id": p.Block, "event": map[string]any{"type": e.Type, "payload": inputPayload(e)}}
	call := a.client.InOrder()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := call(ctx, "block.event", in, nil); err != nil {
			log.Printf("block.event: %v", err)
		}
	}()
}

// inputPayload is an event's payload, in Rex's fields for its type.
func inputPayload(e terminal.Event) map[string]any {
	switch e.Type {
	case "key":
		k := e.Key
		return map[string]any{"key": libghostty.Key(k.Key).String(), "mods": libghostty.Mods(k.Mods).String(),
			"consumed_mods": libghostty.Mods(k.Consumed).String(), "text": k.Text, "unshifted_codepoint": k.Unshifted,
			"composing": k.Composing, "action": [...]string{"release", "press", "repeat"}[k.Action]}
	case "paste":
		return map[string]any{"text": e.Text}
	case "mouse":
		m := map[string]any{"action": [...]string{"press", "release", "motion"}[e.Mouse], "mods": libghostty.Mods(e.Mods).String(), "x": e.X, "y": e.Y}
		if e.Button != 0 {
			m["button"] = libghostty.MouseButton(e.Button).String()
		}
		return m
	case "wheel":
		return map[string]any{"x": e.X, "y": e.Y, "delta_y": e.Rows, "delta_mode": "line", "mods": libghostty.Mods(e.Mods).String()}
	case "focus":
		if e.Focused {
			return map[string]any{"action": "in"}
		}
		return map[string]any{"action": "out"}
	}
	panic("terminal event of no type the app knows: " + e.Type)
}
