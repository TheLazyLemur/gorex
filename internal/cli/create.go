package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"unicode"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"gorex/internal/rex"
)

// terminal is how new, run and split start a terminal: their flags, and
// the command after --.
type terminal struct {
	cwd, shell            string
	env                   []string
	interactive, keepOpen bool
	command               []string
	on                    onHost
}

func (o *terminal) flags(f *pflag.FlagSet) {
	o.on.flag(f, "run the block on")
	f.StringVarP(&o.cwd, "cwd", "c", "", "start the terminal in `DIR`")
	f.BoolVar(&o.keepOpen, "keep-open", false, "leave the terminal open once its command has exited")
	f.StringVar(&o.shell, "shell", "", "run the command through `SHELL`'s login environment; none runs it as it is")
	f.BoolVar(&o.interactive, "interactive", false, "have the shell read its interactive startup files too, as ~/.zshrc")
	f.StringArrayVar(&o.env, "env", nil, "set `NAME`=VALUE, or pass NAME on from this shell; again for more, kept with the terminal, so no secrets")
}

// args splits a command line at --: at most maxBefore arguments before
// it, and the command after it, which must be there when required.
func (o *terminal) args(cmd *cobra.Command, args []string, maxBefore int, required bool) ([]string, error) {
	before := args
	if at := cmd.ArgsLenAtDash(); at >= 0 {
		before, o.command = args[:at], args[at:]
	}
	if err := o.on.check(cmd); err != nil {
		return nil, err
	}
	switch {
	case len(before) > maxBefore:
		return nil, errors.New("a command's arguments go after --")
	case required && len(o.command) == 0:
		return nil, errors.New("give the command to run after --")
	}
	return before, nil
}

// layout is the layout of one terminal block, labelled label.
func (o *terminal) layout(label string) (map[string]any, error) {
	opts := map[string]any{}
	if o.shell != "" {
		opts["shell"] = o.shell
	}
	if len(o.command) > 0 {
		opts["command"] = o.command
	}
	if o.shell == "none" {
		opts["login"] = false
	}
	if o.interactive {
		if o.shell == "none" || len(o.command) == 0 {
			return nil, errors.New("--interactive needs a command run through a shell")
		}
		opts["interactive"] = true
	}
	if o.shell != "" && len(o.command) == 0 {
		return nil, errors.New("--shell requires a command after --")
	}
	if o.cwd != "" {
		opts["cwd"] = o.cwd
	}
	if len(o.env) > 0 {
		env := map[string]any{}
		for _, e := range o.env {
			name, value, set := strings.Cut(e, "=")
			if name == "" {
				return nil, fmt.Errorf("--env: %q names no variable", e)
			}
			if !set {
				// A variable this shell does not have is removed.
				if v, ok := os.LookupEnv(name); ok {
					env[name] = v
				} else {
					env[name] = nil
				}
				continue
			}
			env[name] = value
		}
		opts["env"] = env
	}
	if o.keepOpen {
		opts["exit"] = map[string]any{"on_completion": false}
	}
	block := map[string]any{"flavor": rex.ShellFlavor, "options": opts}
	if label != "" {
		block["label"] = label
	}
	return map[string]any{"block": block}, nil
}

func newCmd(g *globals) *cobra.Command {
	var o terminal
	var window string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "new [LABEL] [-- COMMAND...]",
		Short: "Start a session with a window holding one terminal, and print its ID",
		RunE: func(cmd *cobra.Command, args []string) error {
			before, err := o.args(cmd, args, 1, false)
			if err != nil {
				return err
			}
			layout, err := o.layout("")
			if err != nil {
				return err
			}
			first := map[string]any{"layout": layout}
			if window != "" {
				first["window_label"] = window
			}
			in := map[string]any{"initial_windows": []any{first}}
			if len(before) == 1 {
				in["label"] = before[0]
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			var out json.RawMessage
			if err := o.on.make(s, "session.create", in, layout, &out); err != nil {
				return err
			}
			if asJSON {
				return printJSON(cmd.OutOrStdout(), out)
			}
			var created struct {
				SessionID string `json:"session_id"`
			}
			if err := json.Unmarshal(out, &created); err != nil {
				return fail(exitFailed, "session.create's result: %v", err)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), created.SessionID)
			return err
		},
	}
	o.flags(cmd.Flags())
	cmd.Flags().StringVar(&window, "window", "", "label the first window `LABEL`")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the new session as JSON")
	return cmd
}

// placement is where run and split put a new block, and how.
type placement struct {
	where
	terminal
	split, label string
	ratio        int
	focus        bool
	asJSON, wait bool
	// isRun is set for run, which needs a command and makes a window
	// unless --split asks for a split.
	isRun bool
}

func (p *placement) flags(f *pflag.FlagSet, split string) {
	f.StringVar(&p.split, "split", split, "put the new block on this side of the anchor: right, left, above or below (`DIRECTION`)")
	f.IntVar(&p.ratio, "ratio", 50, "give the new block `PCT` per cent of the split")
	f.StringVarP(&p.block, "block", "b", "", "split `BLOCK`; the focused one when left out")
	f.StringVarP(&p.session, "session", "s", "", "work in `SESSION`")
	f.StringVarP(&p.window, "window", "w", "", "work in `WINDOW`")
	p.terminal.flags(f)
	f.StringVar(&p.label, "label", "", "label the new block `TEXT`")
	f.BoolVar(&p.focus, "focus", true, "focus the new block")
	f.BoolVar(&p.asJSON, "json", false, "print what was made as JSON")
	f.BoolVar(&p.wait, "wait", false, "wait for the terminal's program to exit, and exit with its status")
}

// sides are where a split direction puts the new block: the split's
// direction, and which side of it.
var sides = map[string][2]string{
	"right": {"horizontal", "after"},
	"left":  {"horizontal", "before"},
	"below": {"vertical", "after"},
	"above": {"vertical", "before"},
}

// side reads a split direction.
func side(direction string) ([2]string, error) {
	s, ok := sides[direction]
	if !ok {
		return s, fmt.Errorf("%q is not a split direction: use right, left, above or below", direction)
	}
	return s, nil
}

// ratio is the share of a split the block before it gets, from the share
// in per cent the block on side gets.
func ratio(pct int, side string) (float64, error) {
	if pct < 1 || pct > 99 {
		return 0, errors.New("--ratio takes a per cent from 1 to 99")
	}
	if side == "after" {
		pct = 100 - pct
	}
	return float64(pct) / 100, nil
}

// run makes the terminal, in a new window when it splits none.
func (p *placement) run(g *globals, cmd *cobra.Command, args []string) error {
	if _, err := p.args(cmd, args, 0, p.isRun); err != nil {
		return err
	}
	return p.place(g, cmd, func() (map[string]any, error) { return p.layout(p.label) })
}

// place makes the block layout gives, once the placement is checked, in a
// new window when it splits none.
func (p *placement) place(g *globals, cmd *cobra.Command, layout func() (map[string]any, error)) error {
	in := map[string]any{}
	method := "session.new_window"
	newWindow := p.isRun && p.split == ""
	if newWindow {
		for name, set := range map[string]bool{"window": p.window != "", "block": p.block != "", "ratio": cmd.Flags().Changed("ratio")} {
			if set {
				return fmt.Errorf("--%s needs --split", name)
			}
		}
		in["focus"] = p.focus
	} else {
		s, err := side(p.split)
		if err != nil {
			return err
		}
		r, err := ratio(p.ratio, s[1])
		if err != nil {
			return err
		}
		method = "session.new_split"
		in["direction"], in["side"], in["ratio"] = s[0], s[1], r
		if p.focus {
			in["focus"] = true
		}
	}
	l, err := layout()
	if err != nil {
		return err
	}
	in["layout"] = l
	s, err := g.connect()
	if err != nil {
		return err
	}
	defer s.Close()
	if newWindow {
		t, err := s.session(p.where)
		if err != nil {
			return err
		}
		in["session_id"] = t.SessionID
	} else {
		t, err := s.blocks(p.where, p.block)
		if err != nil {
			return err
		}
		in["session_id"], in["anchor_id"] = t[0].SessionID, t[0].BlockID
	}
	var exits *exitWatch
	if p.wait {
		exits = s.watchExits()
	}
	var out json.RawMessage
	if err := p.on.make(s, method, in, l, &out); err != nil {
		return err
	}
	var made struct {
		BlockIDs []string `json:"block_ids"`
	}
	if err := json.Unmarshal(out, &made); err != nil || len(made.BlockIDs) != 1 {
		return fail(exitFailed, "%s made no one block: %s", method, out)
	}
	w := cmd.OutOrStdout()
	if p.asJSON {
		err = printJSON(w, out)
	} else {
		_, err = fmt.Fprintln(w, made.BlockIDs[0])
	}
	if err != nil || !p.wait {
		return err
	}
	return exits.wait(s, made.BlockIDs[0])
}

// exited is a terminal's program's exit, as its child_exited event tells.
type exited struct {
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error"`
}

// text is how the program ended, in words that drive no terminal: a block on
// a host may give any.
func (e exited) text() string {
	if e.Error == "" {
		return fmt.Sprintf("exit status %d", e.ExitCode)
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, e.Error)
}

// exitWatch keeps the exits the connection hears of, by block, as they
// come, never holding up the connection.
type exitWatch struct {
	mu      sync.Mutex
	seen    map[string]exited
	changed chan struct{}
}

// watchExits starts keeping the exits the connection hears of.
func (s *conn) watchExits() *exitWatch {
	x := &exitWatch{seen: map[string]exited{}, changed: make(chan struct{}, 1)}
	s.OnEvent(func(e rex.Event) {
		var se struct {
			Event struct {
				Type    string `json:"type"`
				Payload struct {
					BlockID string `json:"block_id"`
					Name    string `json:"name"`
					Payload exited `json:"payload"`
				} `json:"payload"`
			} `json:"event"`
		}
		if e.Type != "session_event" || json.Unmarshal(e.Payload, &se) != nil {
			return
		}
		if be := se.Event.Payload; se.Event.Type == "block_event" && be.Name == "child_exited" {
			x.mu.Lock()
			x.seen[be.BlockID] = be.Payload
			x.mu.Unlock()
			select {
			case x.changed <- struct{}{}:
			default:
			}
		}
	})
	return x
}

// wait waits for block's program to exit, and ends the command with its
// status.
func (x *exitWatch) wait(s *conn, block string) error {
	for {
		x.mu.Lock()
		e, ok := x.seen[block]
		x.mu.Unlock()
		switch {
		case !ok:
		case e.ExitCode == 0:
			return nil
		default:
			// A program a signal ended has no status of its own.
			return fail(max(e.ExitCode, exitFailed), "%s", e.text())
		}
		select {
		case <-x.changed:
		case <-s.Closed():
			return fail(exitUnreachable, "the connection to the server was lost before %s's program exited", block)
		}
	}
}

func runCmd(g *globals) *cobra.Command {
	p := &placement{isRun: true}
	cmd := &cobra.Command{
		Use:   "run [flags] -- COMMAND...",
		Short: "Run a command in a new terminal, in a window of its own unless it splits a block",
		RunE:  func(cmd *cobra.Command, args []string) error { return p.run(g, cmd, args) },
	}
	p.flags(cmd.Flags(), "")
	return cmd
}

func splitCmd(g *globals) *cobra.Command {
	p := &placement{}
	cmd := &cobra.Command{
		Use:   "split [flags] [-- COMMAND...]",
		Short: "Split a block, putting a new terminal beside it",
		RunE:  func(cmd *cobra.Command, args []string) error { return p.run(g, cmd, args) },
	}
	p.flags(cmd.Flags(), "right")
	return cmd
}
