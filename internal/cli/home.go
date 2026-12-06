package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

// homeCmd is rex home, hidden as Rex's is: which server this machine
// follows for its hosts.
func homeCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:    "home",
		Short:  "Show or choose the server you follow for your hosts",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := theHome()
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			name := h.label
			if h.thisMachine {
				name = "this machine"
			}
			d, err := g.dial(h.endpoint, h.thisMachine)
			if err != nil {
				if !asJSON {
					fmt.Fprintf(w, "home:      %-34s %s\n", name, h.endpoint)
				}
				var e *exitError
				if errors.As(err, &e) {
					e.msg = fmt.Sprintf("home %s is unreachable: %s", h.label, e.msg)
				}
				return err
			}
			defer d.Close()
			s := &conn{Client: d.Client, g: g}
			var who struct {
				Principal json.RawMessage `json:"principal"`
				Account   string          `json:"account"`
			}
			var st struct {
				Config struct {
					Generation uint64 `json:"generation"`
					Hash       string `json:"hash"`
				} `json:"config"`
			}
			if err := s.call("server.whoami", map[string]any{}, &who); err != nil {
				return err
			}
			if err := s.call("server.status", map[string]any{}, &st); err != nil {
				return err
			}
			if asJSON {
				out := struct {
					Home struct {
						ThisMachine bool   `json:"this_machine"`
						Label       string `json:"label"`
						Endpoint    string `json:"endpoint"`
						HostID      string `json:"host_id"`
						Source      string `json:"source"`
					} `json:"home"`
					Principal json.RawMessage `json:"principal"`
					Account   string          `json:"account"`
					Config    any             `json:"config"`
				}{Principal: who.Principal, Account: who.Account, Config: st.Config}
				out.Home.ThisMachine, out.Home.Label, out.Home.Endpoint, out.Home.HostID, out.Home.Source = h.thisMachine, h.label, h.endpoint, h.hostID, h.source
				return printJSON(w, out)
			}
			shown := d.shown
			if h.thisMachine {
				shown = h.endpoint
			}
			fmt.Fprintf(w, "home:      %-34s %s\n", name, shown)
			if h.hostID != "" {
				fmt.Fprintf(w, "host:      %s\n", h.hostID)
			}
			var p struct {
				Display   string `json:"display"`
				Transport string `json:"transport"`
				Remote    string `json:"remote_addr"`
			}
			json.Unmarshal(who.Principal, &p)
			you := fmt.Sprintf("%s over %s", p.Display, p.Transport)
			// As Rex's, which shows no local peer's address.
			if p.Remote != "" && p.Transport != "unix" && p.Transport != "named_pipe" {
				you += " from " + p.Remote
			}
			fmt.Fprintf(w, "you:       %s, acting as %s\n", you, who.Account)
			fmt.Fprintf(w, "config:    generation %d\n", st.Config.Generation)
			switch h.source {
			case "env":
				fmt.Fprintln(w, "from:      REX_HOME")
			case "file":
				fmt.Fprintf(w, "from:      %s\n", homePath())
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the home and who you are to it as JSON")
	cmd.AddCommand(homeSetCmd(g), homeUnsetCmd())
	return cmd
}

// noHomeEnv refuses to change home.json while REX_HOME takes its place.
func noHomeEnv() error {
	if os.Getenv("REX_HOME") != "" {
		return fail(exitFailed, "the home is set by REX_HOME, unset it to change home.json")
	}
	return nil
}

func homeSetCmd(g *globals) *cobra.Command {
	var label string
	cmd := &cobra.Command{
		Use:   "set ENDPOINT",
		Short: "Follow ENDPOINT for hosts and shortcuts",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := noHomeEnv(); err != nil {
				return err
			}
			endpoint := args[0]
			if err := checkScheme(endpoint); err != nil {
				return err
			}
			if label == "" {
				label = endpointName(endpoint)
			}
			d, err := g.dial(endpoint, false)
			if err != nil {
				var e *exitError
				if errors.As(err, &e) {
					e.msg = fmt.Sprintf("home was not changed: home %s is unreachable: %s", label, e.msg)
				}
				return err
			}
			defer d.Close()
			var st struct {
				HostID string `json:"host_id"`
			}
			if err := (&conn{Client: d.Client, g: g}).call("server.status", map[string]any{}, &st); err != nil {
				return err
			}
			b, _ := json.MarshalIndent(homeFile{Version: 1, Endpoint: endpoint, HostID: st.HostID, Label: label}, "", "  ")
			if err := os.MkdirAll(filepath.Dir(homePath()), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(homePath(), append(b, '\n'), 0o600); err != nil {
				return err
			}
			host := st.HostID
			if len(host) > 8 {
				host = host[:8] + "…"
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Home is now %s (host %s), reached at %s.\n", label, host, endpoint)
			return err
		},
	}
	cmd.Flags().StringVar(&label, "label", "", "call the home `NAME` in what is printed")
	return cmd
}

func homeUnsetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "unset",
		Short: "Follow this machine again",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := noHomeEnv(); err != nil {
				return err
			}
			if err := os.Remove(homePath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "Home is this machine again.")
			return err
		},
	}
}
