//go:build !unix

package blockplugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Plugin is never made here: Start fails.
type Plugin struct{}

// Start refuses: a plugin's pipes and process group need Unix.
//
// shortcut: Rex 1.1.0 runs block plugins on Unix alone, as far as recorded; add the Windows side once a Windows Rex shows how it passes the pipes.
func Start(context.Context, Config) (*Plugin, error) {
	return nil, fmt.Errorf("block plugins cannot run on this system: %w", errors.ErrUnsupported)
}

func (*Plugin) Welcome() Welcome                                          { panic("no plugin") }
func (*Plugin) Done() <-chan struct{}                                     { panic("no plugin") }
func (*Plugin) Left() <-chan struct{}                                     { panic("no plugin") }
func (*Plugin) Err() error                                                { panic("no plugin") }
func (*Plugin) Exit() (state, reason string)                              { panic("no plugin") }
func (*Plugin) Send(Message) error                                        { panic("no plugin") }
func (*Plugin) Request(context.Context, Request) (json.RawMessage, error) { panic("no plugin") }
func (*Plugin) Shutdown(time.Duration) error                              { panic("no plugin") }
func (*Plugin) Kill()                                                     { panic("no plugin") }
func (*Plugin) OpenTerminal(context.Context, *TerminalOpen) (*Terminal, error) {
	panic("no plugin")
}

// Terminal is never made here either.
type Terminal struct{}

func (*Terminal) Read([]byte) (int, error)     { panic("no terminal") }
func (*Terminal) Input([]byte) error           { panic("no terminal") }
func (*Terminal) Resize(TerminalSize) error    { panic("no terminal") }
func (*Terminal) Stop()                        { panic("no terminal") }
func (*Terminal) Cancel() error                { panic("no terminal") }
func (*Terminal) Closed() (*DataClosed, error) { panic("no terminal") }
