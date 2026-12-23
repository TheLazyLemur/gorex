package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"gorex/internal/rex"
)

func blockCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "block",
		Short: "List, inspect, drive and arrange blocks",
	}
	cmd.AddCommand(blockNewCmd(g), blockLsCmd(g), blockInspectCmd(g), blockFocusCmd(g), blockTypesCmd(g),
		sendCmd(g), sendKeyCmd(g), captureCmd(g), zoomCmd(g), moveCmd(g), swapCmd(g),
		notMade("stream BLOCK [DATA_REF]"), blockCallCmd(g), blockRenameCmd(g), blockCloseCmd(g))
	return cmd
}

func blockNewCmd(g *globals) *cobra.Command {
	p := &placement{}
	cmd := &cobra.Command{
		Use:   "new [flags] FLAVOR [OPTIONS]",
		Short: "Split a block, putting a new block of any flavor beside it, and print its ID",
		Long: `Split a block, putting a new block of FLAVOR beside it, and print its ID.

FLAVOR is a flavor's full name, as rex block types lists it. OPTIONS are the
flavor's own options as a JSON object: as it is, @ and a file holding one, or -
for one piped in. Left out, the flavor's defaults are used.

For a terminal, use rex split: it starts the shell in this directory and has a
terminal's flags, such as --cwd and --env.

--host runs the block on another of the server's hosts, which has to offer
FLAVOR: rex -S HOST block types lists what it does.`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := p.on.check(cmd); err != nil {
				return err
			}
			block := map[string]any{"flavor": args[0]}
			if len(args) == 2 {
				o, err := callArgs(args[1], cmd.InOrStdin())
				if err != nil {
					return err
				}
				block["options"] = o
			}
			if p.label != "" {
				block["label"] = p.label
			}
			return p.place(g, cmd, func() (map[string]any, error) { return map[string]any{"block": block}, nil })
		},
	}
	f := cmd.Flags()
	f.StringVar(&p.split, "split", "right", "put the new block on this side of the anchor: right, left, above or below (`DIRECTION`)")
	f.IntVar(&p.ratio, "ratio", 50, "give the new block `PCT` per cent of the split")
	f.StringVarP(&p.block, "block", "b", "", "split `BLOCK`; the focused one when left out")
	f.StringVarP(&p.session, "session", "s", "", "work in `SESSION`")
	f.StringVarP(&p.window, "window", "w", "", "work in `WINDOW`")
	p.on.flag(f, "run the block on")
	f.StringVar(&p.label, "label", "", "label the new block `TEXT`")
	f.BoolVar(&p.focus, "focus", true, "focus the new block")
	f.BoolVar(&p.asJSON, "json", false, "print what was made as JSON")
	return cmd
}

// listedBlock is a block as session.list_blocks describes it.
type listedBlock struct {
	BlockID   string `json:"block_id"`
	Label     string `json:"label"`
	Flavor    string `json:"flavor"`
	Placement string `json:"placement"`
	WindowID  string `json:"window_id"`
	Host      string `json:"host"`
	Owner     string `json:"owner"`
	// Availability is left out while the block is available.
	Availability *rex.Availability `json:"availability"`
}

// state is a block's STATE in rex block ls: running, or its availability's
// state and reason.
func (b listedBlock) state() string {
	if b.Availability == nil {
		return "running"
	}
	return b.Availability.State + ": " + b.Availability.Reason
}

func blockLsCmd(g *globals) *cobra.Command {
	var w where
	var on onHost
	var local, all, asJSON, quiet, short bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "Show a session's blocks, or every session's, placed in a window or not",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := on.check(cmd); err != nil {
				return err
			}
			if all && asJSON {
				return errJSONOneSession(cmd)
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			if err := on.find(s); err != nil {
				return err
			}
			var only string
			if w.window != "" {
				t, err := s.resolve([]string{"window"}, where{session: w.session}.scope(), w.window)
				if err != nil {
					return err
				}
				only = t[0].WindowID
			}
			sessions, every, err := s.listed(w.session, all)
			if err != nil {
				return err
			}
			if every && asJSON {
				return errJSONOneSession(cmd)
			}
			rows := [][]string{}
			if !quiet {
				rows = append(rows, withSession(len(sessions) > 1, "SESSION", []string{"WINDOW", "ID", "FLAVOR", "LABEL", "HOST", "PLACEMENT", "STATE", "OWNER"}))
			}
			var hosts []listedHost
			far := false // a block runs on another host
			for _, t := range sessions {
				if err := s.attach(t.SessionID); err != nil {
					return err
				}
				var out struct {
					Blocks []json.RawMessage `json:"blocks"`
				}
				if err := s.call("session.list_blocks", map[string]any{"session_id": t.SessionID}, &out); err != nil {
					return err
				}
				v, _, err := s.view(t.SessionID)
				if err != nil {
					return err
				}
				position := map[string]string{"": "-"}
				for i, win := range v.Windows {
					position[string(win.WindowID)] = strconv.Itoa(i + 1)
				}
				kept := []json.RawMessage{}
				for _, raw := range out.Blocks {
					var b listedBlock
					if err := json.Unmarshal(raw, &b); err != nil {
						return fail(exitFailed, "session.list_blocks's result: %v", err)
					}
					if only != "" && b.WindowID != only || local && b.Host != "" || on.id != "" && b.Host != on.id {
						continue
					}
					kept = append(kept, raw)
					id, owner := b.BlockID, "-"
					if short {
						id = shortID(id)
					}
					if b.Owner != "" {
						owner = b.Owner
						if short {
							owner = shortID(owner)
						}
					}
					host := "-"
					if b.Host != "" {
						if !far {
							far = true
							hosts, _ = s.hosts() // without the list, a host goes by its ID, as Rex has it
						}
						if host = hostName(hosts, b.Host); short && host == b.Host {
							host = shortID(host)
						}
					}
					if quiet {
						rows = append(rows, []string{b.BlockID})
					} else {
						rows = append(rows, withSession(len(sessions) > 1, t.Label, []string{position[b.WindowID], id, b.Flavor, b.Label, host, b.Placement, b.state(), owner}))
					}
				}
				if asJSON {
					return printJSON(cmd.OutOrStdout(), map[string]any{"blocks": kept})
				}
			}
			if !far && !quiet {
				at := slices.Index(rows[0], "HOST")
				for i := range rows {
					rows[i] = slices.Delete(rows[i], at, at+1)
				}
			}
			return table(cmd.OutOrStdout(), rows)
		},
	}
	f := cmd.Flags()
	w.flags(f, false)
	f.BoolVarP(&all, "all", "A", false, "show every session's blocks")
	on.flag(f, "show only the blocks that run on")
	f.BoolVar(&local, "local", false, "show only the blocks that run on the server itself")
	cmd.MarkFlagsMutuallyExclusive("host", "local")
	f.BoolVar(&asJSON, "json", false, "print the session's blocks as JSON")
	f.BoolVarP(&quiet, "quiet", "q", false, "print only the blocks' full IDs, a line each")
	f.BoolVar(&short, "short", true, "show the end of each ID; --short=false shows the whole ID")
	return cmd
}

// described is what session.describe_block tells of a block.
type described struct {
	Block struct {
		listedBlock
		CreatorName string `json:"creator_name"`
		HostID      string `json:"host_id"`
	} `json:"block"`
	API struct {
		Events  map[string]json.RawMessage `json:"events"`
		Methods map[string]struct {
			Description string `json:"description"`
			Actions     []struct {
				Name  string `json:"name"`
				Title string `json:"title"`
			} `json:"actions"`
		} `json:"methods"`
	} `json:"api"`
}

// describe asks the server what a block is and which methods and events
// it has.
func (s *conn) describe(t found) (described, json.RawMessage, error) {
	var raw json.RawMessage
	if err := s.call("session.describe_block", map[string]any{"session_id": t.SessionID, "block_id": t.BlockID}, &raw); err != nil {
		return described{}, nil, err
	}
	var d described
	if err := json.Unmarshal(raw, &d); err != nil {
		return d, nil, fail(exitFailed, "session.describe_block's result: %v", err)
	}
	return d, raw, nil
}

func blockInspectCmd(g *globals) *cobra.Command {
	var w where
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "inspect [BLOCK]",
		Short: "Show a block and the methods and events it has",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.blocks(w, first(args))
			if err != nil {
				return err
			}
			d, raw, err := s.describe(t[0])
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				return printJSON(out, joined(field("session_id", t[0].SessionID), raw))
			}
			b := d.Block
			owner := "-"
			if b.Owner != "" {
				owner = "…" + shortID(b.Owner)
			}
			host := b.HostID
			if b.Host != "" {
				hosts, _ := s.hosts()
				if host = hostName(hosts, b.Host); host == b.Host {
					host += " (not in the server's host list)"
				} else {
					host += " (" + b.Host + ")"
				}
				host += "\nhost_id: " + b.HostID
			}
			fmt.Fprintf(out, "block: %s\nsession: %s\nlabel: %s\ncreator: %s\nflavor: %s\nhost: %s\nplacement: %s\nowner: %s\nwindow: %s\nmethods: %d\nevents: %d\n\n",
				b.BlockID, t[0].SessionID, b.Label, b.CreatorName, b.Flavor, host, b.Placement, owner, orDash(b.WindowID), len(d.API.Methods), len(d.API.Events))
			rows := [][]string{{"METHOD", "DESCRIPTION"}}
			for _, name := range slices.Sorted(maps.Keys(d.API.Methods)) {
				m := d.API.Methods[name]
				rows = append(rows, []string{name, m.Description})
				for _, a := range m.Actions {
					rows = append(rows, []string{"  action " + a.Name, a.Title})
				}
			}
			if err := table(out, rows); err != nil {
				return err
			}
			fmt.Fprintln(out, "\nEVENT")
			for _, name := range slices.Sorted(maps.Keys(d.API.Events)) {
				fmt.Fprintln(out, name)
			}
			return nil
		},
	}
	w.flags(cmd.Flags(), false)
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the block, its methods and its events as JSON, with their schemas")
	return cmd
}

func blockTypesCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "types",
		Short: "Show the flavors of block the server can make",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			var raw json.RawMessage
			if err := s.call("block_creator.list", map[string]any{}, &raw); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				return printJSON(out, raw)
			}
			var list struct {
				Creators []struct {
					Flavors []struct {
						Flavor      string `json:"flavor"`
						Title       string `json:"title"`
						Description string `json:"description"`
					} `json:"flavors"`
					// Availability is left out while the creator can make blocks.
					Availability *rex.Availability `json:"availability"`
				} `json:"creators"`
			}
			if err := json.Unmarshal(raw, &list); err != nil {
				return fail(exitFailed, "block_creator.list's result: %v", err)
			}
			rows := [][]string{{"FLAVOR", "TITLE", "STATE", "DESCRIPTION"}}
			for _, c := range list.Creators {
				state := "available"
				if a := c.Availability; a != nil {
					state = a.State + ": " + a.Reason
				}
				for _, f := range c.Flavors {
					rows = append(rows, []string{f.Flavor, f.Title, state, f.Description})
				}
			}
			return table(out, rows)
		},
	}
	helpHere(cmd)
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the server's creators and their flavors as JSON")
	return cmd
}

// callArgs reads block call's ARGS: a JSON object as it is, @ and a file
// holding one, or - for one piped in.
func callArgs(arg string, stdin io.Reader) (json.RawMessage, error) {
	b := []byte(arg)
	switch {
	case arg == "-":
		var err error
		if b, err = io.ReadAll(stdin); err != nil {
			return nil, fmt.Errorf("reading JSON from stdin: %v", err)
		}
	case strings.HasPrefix(arg, "@"):
		var err error
		if b, err = os.ReadFile(arg[1:]); err != nil {
			return nil, fmt.Errorf("reading JSON from file %q: %v", arg[1:], err)
		}
	}
	b = bytes.TrimSpace(b)
	switch {
	case len(b) == 0:
		return nil, errors.New("JSON argument must not be empty")
	case !json.Valid(b):
		return nil, errors.New("invalid JSON in argument")
	case b[0] != '{':
		return nil, errors.New("JSON from argument must be an object")
	}
	return b, nil
}

func blockCallCmd(g *globals) *cobra.Command {
	var w where
	cmd := &cobra.Command{
		Use:   "call METHOD [ARGS]",
		Short: "Call one of a block's methods, its result printed as JSON, indented on a terminal",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			in := map[string]any{"method": args[0]}
			if len(args) == 2 {
				a, err := callArgs(args[1], cmd.InOrStdin())
				if err != nil {
					return err
				}
				in["args"] = a
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.blocks(w, w.block)
			if err != nil {
				return err
			}
			d, _, err := s.describe(t[0])
			if err != nil {
				return err
			}
			if _, ok := d.API.Methods[args[0]]; !ok {
				return fail(exitFailed, "block %s has no method %q; methods: %s", shortID(t[0].BlockID), args[0], strings.Join(slices.Sorted(maps.Keys(d.API.Methods)), ", "))
			}
			in["session_id"], in["block_id"] = t[0].SessionID, t[0].BlockID
			var raw json.RawMessage
			if err := s.call("block.method", in, &raw); err != nil {
				return err
			}
			var b bytes.Buffer
			if isTerminal(os.Stdout) {
				err = json.Indent(&b, raw, "", "  ")
			} else {
				err = json.Compact(&b, raw)
			}
			if err != nil {
				return fail(exitFailed, "%s's result: %v", args[0], err)
			}
			b.WriteByte('\n')
			_, err = b.WriteTo(cmd.OutOrStdout())
			return err
		},
	}
	w.flags(cmd.Flags(), true)
	return cmd
}

func blockFocusCmd(g *globals) *cobra.Command {
	var w where
	cmd := &cobra.Command{
		Use:   "focus [BLOCK]",
		Short: "Focus a block, making its window the active one",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.blocks(w, first(args))
			if err != nil {
				return err
			}
			return s.call("session.focus_block", map[string]any{"session_id": t[0].SessionID, "block_id": t[0].BlockID}, nil)
		},
	}
	w.flags(cmd.Flags(), false)
	return cmd
}

func blockRenameCmd(g *globals) *cobra.Command {
	var w where
	cmd := &cobra.Command{
		Use:   "rename [BLOCK] LABEL",
		Short: "Label a block LABEL",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.blocks(w, first(args[:len(args)-1]))
			if err != nil {
				return err
			}
			return s.call("session.set_block_label", map[string]any{"session_id": t[0].SessionID, "block_id": t[0].BlockID, "label": args[len(args)-1]}, nil)
		},
	}
	w.flags(cmd.Flags(), false)
	return cmd
}

func blockCloseCmd(g *globals) *cobra.Command {
	var w where
	cmd := &cobra.Command{
		Use:   "close BLOCK...",
		Short: "Close blocks, ending what runs in them, once each is found",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			ts, err := s.resolve([]string{"block"}, w.scope(), args...)
			if err != nil {
				return err
			}
			for _, t := range ts {
				if err := s.attach(t.SessionID); err != nil {
					return err
				}
				if err := s.call("block.close", map[string]any{"session_id": t.SessionID, "block_id": t.BlockID}, nil); err != nil {
					return err
				}
			}
			return nil
		},
	}
	w.flags(cmd.Flags(), false)
	return cmd
}
