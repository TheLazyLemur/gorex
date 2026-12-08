package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/skip2/go-qrcode"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"gorex/internal/rex"
)

// tailscaleStatus is the part of built-in Tailscale's status the CLI
// shows as lines.
type tailscaleStatus struct {
	State      string   `json:"state"`
	Error      string   `json:"error"`
	AuthURL    string   `json:"auth_url"`
	Tags       []string `json:"tags"`
	ControlURL string   `json:"control_url"`
	Outbound   bool     `json:"outbound"`
	HTTPS      *struct {
		State string `json:"state"`
		URL   string `json:"url"`
	} `json:"https"`
}

// printTailscale writes built-in Tailscale's status, raw, as Rex's CLI
// does: its state, then a line for each detail it has.
func printTailscale(w io.Writer, raw json.RawMessage) {
	var ts tailscaleStatus
	if json.Unmarshal(raw, &ts) != nil || ts.State == "" {
		return
	}
	state := map[string]string{"needs_login": "needs login", "needs_machine_approval": "needs device approval"}[ts.State]
	fmt.Fprintf(w, "tailscale: %s\n", cmp.Or(state, ts.State))
	line := func(name, v string) {
		if v != "" {
			fmt.Fprintf(w, "  %s: %s\n", name, v)
		}
	}
	line("error", ts.Error)
	line("authenticate", ts.AuthURL)
	line("tags", strings.Join(ts.Tags, ", "))
	line("control server", ts.ControlURL)
	if ts.Outbound {
		line("outbound", "on, so this machine reaches tailnet hosts through it")
	}
	if ts.HTTPS != nil {
		line("https", cmp.Or(ts.HTTPS.URL, ts.HTTPS.State))
	}
}

func serverTailscaleCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tailscale",
		Short: "Look after the server's built-in Tailscale node",
	}
	var (
		hostname, keyFile, controlURL string
		allow, outbound               bool
		tags                          []string
	)
	onFlags := func(f *pflag.FlagSet) {
		f.StringVar(&hostname, "hostname", "", "call the device `NAME` on the tailnet if this starts it (the server's own name when left out)")
		f.BoolVar(&allow, "allow-tailnet-members", false, "let in anyone the tailnet's rules allow, not only the node's owner")
		f.StringVar(&keyFile, "auth-key-file", "", "sign a new node in with the one-time auth key in `FILE` ('-' for stdin)")
		f.StringArrayVar(&tags, "advertise-tag", nil, "sign a new node in with the tag `TAG`, as tag:rex; again for more")
		f.StringVar(&controlURL, "control-url", "", "sign a node this starts in with the control server at `URL`, such as Headscale's")
		f.BoolVar(&outbound, "outbound", false, "also let commands and apps on this machine reach the tailnet's hosts through the node")
	}
	on := tailscaleCmd(g, "on", "Serve the API on the tailnet", "server.tailscale.enable", false, onFlags, func(*cobra.Command, []string) (any, error) {
		if len(tags) > 0 && !allow {
			return nil, usageError{"--advertise-tag requires --allow-tailnet-members"}
		}
		in := map[string]any{"allow_tailnet_members": allow, "outbound": outbound}
		for k, v := range map[string]string{"hostname": hostname, "control_url": controlURL} {
			if v != "" {
				in[k] = v
			}
		}
		if len(tags) > 0 {
			in["advertise_tags"] = tags
		}
		if keyFile != "" {
			key, err := readAuthKey(keyFile)
			if err != nil {
				return nil, err
			}
			in["auth_key"] = key
		}
		return in, nil
	})
	on.Long = "Serve the API on the tailnet, through the server's own Tailscale node.\n\n" +
		"It may run again: a node that is on only takes --allow-tailnet-members and --outbound. The node stays on until the server stops; start the server with --tailscale to have it on from the start. A node that has never signed in shows the link to sign in with in the server's log and in 'rex server status', or signs in with --auth-key-file, a file holding a one-time auth key ('-' for stdin; the key is never an argument, which the process list would show). --advertise-tag and the key apply only as the node first signs in.\n\n" +
		"--control-url signs a node this command starts in with another control server, such as Headscale; each control server keeps a sign-in of its own. Turn a node off before moving it. The server's --tailscale-control-url serves when it is left out."
	off := tailscaleCmd(g, "off", "Stop serving the API on the tailnet", "server.tailscale.disable", false, nil, nil)
	off.Long = "Stop serving the API on the tailnet. It may run again. The tailnet's clients are dropped and sessions keep running; the node keeps its sign-in for the next 'on', and 'logout' forgets it."
	logout := tailscaleCmd(g, "logout", "Sign the node out of Tailscale and stop serving on the tailnet", "server.tailscale.logout", true, nil, nil)
	logout.Long = "Sign the node out of Tailscale and stop serving on the tailnet: the next 'on' signs in again. With the node off, the kept sign-in stays."
	login := tailscaleCmd(g, "login", "Ask Tailscale for a link to sign in with", "server.tailscale.login", true, nil, nil)
	login.Long = "Ask Tailscale for a link that signs the node in. Tailscale may take a few seconds to make it: when none shows, run it again, or look at 'rex server status'."
	rename := tailscaleCmd(g, "rename NAME", "Rename the node that is on", "server.tailscale.rename", true, nil, func(_ *cobra.Command, args []string) (any, error) {
		return map[string]any{"hostname": args[0]}, nil
	})
	rename.Args = cobra.ExactArgs(1)
	rename.Long = "Rename the node that is on, keeping it running and signed in. NAME is one DNS label: 1 to 63 ASCII letters, digits and hyphens, with no hyphen first or last. The new DNS name may follow after the command ends."
	cmd.AddCommand(on, off, logout, login, rename, tailscalePairCmd(g))
	return cmd
}

// tailscaleCmd is a command that calls method with what args gives, or
// nothing, and shows built-in Tailscale's status after it.
//
// Its flags come in Rex's order: more's, then --json, with --help first
// where helpFirst says.
func tailscaleCmd(g *globals, use, short, method string, helpFirst bool, more func(*pflag.FlagSet), args func(*cobra.Command, []string) (any, error)) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, argv []string) error {
			var in any = map[string]any{}
			if args != nil {
				var err error
				if in, err = args(cmd, argv); err != nil {
					return err
				}
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			var out struct {
				Tailscale json.RawMessage `json:"tailscale"`
			}
			if err := s.streamCall(method, in, &out); err != nil {
				return err
			}
			if asJSON {
				return printJSON(cmd.OutOrStdout(), out.Tailscale)
			}
			printTailscale(cmd.OutOrStdout(), out.Tailscale)
			return nil
		},
	}
	if helpFirst {
		cmd.InitDefaultHelpFlag()
	}
	if more != nil {
		more(cmd.Flags())
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the node's state as JSON")
	return cmd
}

// streamCall calls method as the connection's first request, a failure
// reported as Rex's CLI reports one.
func (s *conn) streamCall(method string, in, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), s.g.timeout)
	defer cancel()
	err := s.CallContext(ctx, method, in, out)
	var api *rex.APIError
	if errors.As(err, &api) && api.Code == rex.CodeBlockedByDevicePolicy {
		e := fail(exitFailed, "%s.", api.Msg)
		e.lines = []string{"Only an administrator of this machine can change its device policy, so ask whoever manages it. To see the policy, run 'rex server device-policy' on this machine."}
		return e
	}
	if errors.As(err, &api) {
		return fail(exitFailed, "stream response \"control-1\" failed: %s (status=%d code=%s)", api.Msg, api.Status, api.Code)
	}
	if err != nil {
		return fail(exitFailed, "%s: %v", method, err)
	}
	return nil
}

// readAuthKey reads an auth key from the file named, or stdin for -.
func readAuthKey(name string) (string, error) {
	var b []byte
	var err error
	if name == "-" {
		b, err = io.ReadAll(os.Stdin)
	} else {
		b, err = os.ReadFile(name)
	}
	if err != nil {
		return "", fail(exitFailed, "reading the tailscale auth key: %v", err)
	}
	key := strings.TrimSpace(string(b))
	if key == "" {
		return "", fail(exitFailed, "the tailscale auth key file %s is empty", name)
	}
	return key, nil
}

func tailscalePairCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "pair",
		Short: "Show a QR code another device scans to reach the server",
		Long:  "Show the server's address on the tailnet as a QR code, for GoRex or Rex on another device to scan.\n\nThe code is the address alone, no credential: the other device must be on the same tailnet. Tailscale must be on, and its HTTPS address ready.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			var st struct {
				Tailscale tailscaleStatus `json:"tailscale"`
			}
			if err := s.call("server.status", map[string]any{}, &st); err != nil {
				return err
			}
			ts := st.Tailscale
			switch {
			case ts.State == "" || ts.State == "disabled":
				return fail(exitFailed, "tailscale is off (turn it on with 'rex -S %s server tailscale on')", s.endpoint)
			case ts.HTTPS == nil || ts.HTTPS.URL == "":
				return fail(exitFailed, "tailscale HTTPS is not ready yet (try again in a few seconds)")
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return printJSON(w, map[string]string{"url": ts.HTTPS.URL})
			}
			code, err := qrcode.New(ts.HTTPS.URL, qrcode.Medium)
			if err != nil {
				return fail(exitFailed, "making the QR code: %v", err)
			}
			fmt.Fprint(w, code.ToSmallString(false))
			fmt.Fprintln(w, ts.HTTPS.URL)
			return nil
		},
	}
	cmd.InitDefaultHelpFlag()
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the address as JSON")
	return cmd
}
