package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"gorex/internal/devicepolicy"
	"gorex/internal/rex"
)

func lsCmd(g *globals) *cobra.Command {
	var asJSON, quiet, short bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "Show the server's sessions",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			type listed struct {
				SessionID string `json:"session_id"`
				Label     string `json:"label"`
			}
			out := struct {
				Sessions []listed `json:"sessions"`
			}{Sessions: []listed{}}
			if err := s.call("session.list", map[string]any{}, &out); err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return printJSON(w, out)
			}
			rows := [][]string{}
			if !quiet {
				rows = append(rows, []string{"LABEL", "ID"})
			}
			for _, l := range out.Sessions {
				id := l.SessionID
				if short && !quiet {
					id = shortID(id)
				}
				if quiet {
					rows = append(rows, []string{id})
				} else {
					rows = append(rows, []string{l.Label, id})
				}
			}
			return table(w, rows)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the sessions as JSON, with full IDs")
	cmd.Flags().BoolVarP(&quiet, "quiet", "q", false, "print only the sessions' full IDs, a line each")
	cmd.Flags().BoolVar(&short, "short", true, "show the end of each ID; --short=false shows the whole ID")
	cmd.MarkFlagsMutuallyExclusive("json", "quiet")
	return cmd
}

func killCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "kill SESSION...",
		Short: "End sessions and everything running in them",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			// Every target resolves before any session ends.
			targets, err := s.resolve([]string{"session"}, nil, args...)
			if err != nil {
				return err
			}
			for _, t := range targets {
				in := map[string]any{"session_id": t.SessionID}
				if err := s.call("session.attach", in, nil); err != nil {
					return err
				}
				if err := s.call("session.destroy", in, nil); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

// buildInfo is what rex version tells of this build.
type buildInfo struct {
	RexVersion  string     `json:"rex_version"`
	Platform    string     `json:"platform"`
	Commit      string     `json:"commit,omitempty"`
	BuiltAt     *time.Time `json:"built_at,omitempty"`
	Dirty       bool       `json:"dirty"`
	APIRevision int        `json:"api_revision"`
}

func versionCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "version",
		Short: "Show which GoRex this rex is",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			v := buildInfo{RexVersion: rex.Version, Platform: runtime.GOOS + "_" + runtime.GOARCH, APIRevision: rex.APIRevision}
			if bi, ok := debug.ReadBuildInfo(); ok {
				for _, kv := range bi.Settings {
					switch kv.Key {
					case "vcs.revision":
						v.Commit = kv.Value
					case "vcs.time":
						if at, err := time.Parse(time.RFC3339, kv.Value); err == nil {
							v.BuiltAt = &at
						}
					case "vcs.modified":
						v.Dirty = kv.Value == "true"
					}
				}
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return printJSON(w, v)
			}
			fmt.Fprintf(w, "rex %s\n", v.RexVersion)
			// shortcut: a build without version control information, as go run's, leaves out commit and built; Rex's releases always have both, and nothing tells what Rex prints without.
			if v.Commit != "" {
				fmt.Fprintf(w, "commit: %s\n", v.Commit)
			}
			if v.BuiltAt != nil {
				fmt.Fprintf(w, "built: %s\n", v.BuiltAt.UTC().Format(time.RFC3339))
			}
			fmt.Fprintf(w, "api: revision %d (supports %d to %d)\n", rex.APIRevision, rex.MinAPIRevision, rex.APIRevision)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the version as JSON")
	return cmd
}

// serverFacts is what server.whoami, server.status and server.version
// say, which whoami and server status show.
type serverFacts struct {
	who struct {
		Principal json.RawMessage `json:"principal"`
		Account   string          `json:"account"`
	}
	status struct {
		PID            int               `json:"pid"`
		InstanceID     string            `json:"instance_id"`
		HostID         string            `json:"host_id"`
		StartedAt      time.Time         `json:"started_at"`
		ExitEmpty      bool              `json:"exit_empty"`
		SessionCount   int               `json:"session_count"`
		Tailscale      json.RawMessage   `json:"tailscale"`
		DevicePolicy   json.RawMessage   `json:"device_policy"`
		Pairing        json.RawMessage   `json:"pairing"`
		APIRevision    int               `json:"api_revision"`
		APIMinRevision int               `json:"api_min_revision"`
		Listeners      []json.RawMessage `json:"listeners"`
		// Plugins is as the server gave it, for --json.
		Plugins json.RawMessage `json:"plugins"`
	}
	version struct {
		RexVersion string `json:"rex_version"`
	}
	// hasPolicy is whether the server's welcome lists the device_policy
	// feature, which has it leave device_policy out of server.status when
	// there is no policy, where an older server never says.
	hasPolicy bool
}

// noPolicy is device_policy where the server left it out for there being
// no policy, as Rex's CLI fills it in.
const noPolicy = `{"managed": false, "remote_access": {"allowed": true}, "tailscale": {"allowed": true}, "anonymous": {"allowed": true}, "pairing": {"allowed": true}, "network_plugins": {"allowed": true}, "websocket_origins": {"any": true}}`

func (s *conn) serverFacts() (serverFacts, error) {
	var f serverFacts
	for method, out := range map[string]any{"server.whoami": &f.who, "server.status": &f.status, "server.version": &f.version} {
		if err := s.call(method, map[string]any{}, out); err != nil {
			return f, err
		}
	}
	f.status.StartedAt = f.status.StartedAt.UTC()
	if f.hasPolicy = slices.Contains(s.Features, "device_policy"); f.hasPolicy && len(f.status.DevicePolicy) == 0 {
		f.status.DevicePolicy = json.RawMessage(noPolicy)
	}
	return f, nil
}

// print writes the facts as lines, you first: with the account the
// server acts as for whoami.
func (f serverFacts) print(w io.Writer, endpoint string, account bool) {
	var p struct {
		Display    string `json:"display"`
		Transport  string `json:"transport"`
		RemoteAddr string `json:"remote_addr"`
	}
	json.Unmarshal(f.who.Principal, &p)
	fmt.Fprintf(w, "you: %s over %s", p.Display, p.Transport)
	// As Rex's: a local peer's address, "@" on Linux or the server's
	// own pipe on Windows, is not shown.
	if p.RemoteAddr != "" && p.Transport != "unix" && p.Transport != "named_pipe" {
		fmt.Fprintf(w, " from %s", p.RemoteAddr)
	}
	if account {
		fmt.Fprintf(w, ", acting as %s", f.who.Account)
	}
	fmt.Fprintf(w, "\nendpoint: %s\n", endpoint)
	for _, raw := range f.status.Listeners {
		var l struct {
			Endpoint  string   `json:"endpoint"`
			Addresses []string `json:"addresses"`
			Transport string   `json:"transport"`
			Admission string   `json:"admission"`
			Primary   bool     `json:"primary"`
		}
		json.Unmarshal(raw, &l)
		how := []string{l.Transport}
		if l.Admission != "" {
			how = append(how, l.Admission)
		}
		if l.Primary {
			how = append(how, "primary")
		}
		at := ""
		// Where it is bound, when that is not what its endpoint says, as a
		// TCP address with port 0 is not; a socket's or pipe's endpoint
		// says it.
		named := filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(l.Endpoint, "unix://"), "npipe://"))
		if bound := strings.Join(l.Addresses, ", "); bound != "" && bound != named {
			at = " at " + bound
		}
		fmt.Fprintf(w, "listener: %s%s (%s)\n", l.Endpoint, at, strings.Join(how, ", "))
	}
	st := f.status
	fmt.Fprintf(w, "pid: %d\ninstance: %s\nhost: %s\nstarted: %s\nversion: %s\n", st.PID, st.InstanceID, st.HostID, st.StartedAt.Format(time.RFC3339), f.version.RexVersion)
	fmt.Fprintf(w, "api: revision %d (supports %d to %d)\n", st.APIRevision, st.APIMinRevision, st.APIRevision)
	fmt.Fprintf(w, "exit-empty: %t\nsessions: %d\n", st.ExitEmpty, st.SessionCount)
	printTailscale(w, f.status.Tailscale)
	f.printPairing(w)
	if f.hasPolicy {
		var p *devicepolicy.Status
		json.Unmarshal(f.status.DevicePolicy, &p)
		p.WriteText(w)
	}
	printPlugins(w, f.status.Plugins)
}

// printPlugins writes each block plugin's state, in Rex's form.
func printPlugins(w io.Writer, raw json.RawMessage) {
	var plugins []struct {
		Name          string            `json:"name"`
		Availability  *rex.Availability `json:"availability"`
		PID           int               `json:"pid"`
		Version       string            `json:"version"`
		Restarts      int               `json:"restarts"`
		Creators      []string          `json:"creators"`
		UpdatePending bool              `json:"update_pending"`
		LastError     *struct {
			Message       string `json:"message"`
			PluginMessage string `json:"plugin_message"`
		} `json:"last_error"`
	}
	json.Unmarshal(raw, &plugins)
	for _, p := range plugins {
		state := "running"
		if a := p.Availability; a != nil {
			state = a.State + ": " + a.Reason
			if !a.RetryAt.IsZero() {
				if in := time.Until(a.RetryAt).Round(time.Second); in > 0 {
					state += ", retry in " + in.String()
				} else {
					state += ", retry now"
				}
			}
		}
		var facts []string
		if p.PID != 0 {
			facts = append(facts, fmt.Sprintf("pid %d", p.PID))
		}
		if p.Version != "" {
			facts = append(facts, "version "+p.Version)
		}
		if p.UpdatePending {
			facts = append(facts, "its program has a new version")
		}
		if len(facts) > 0 {
			state += " (" + strings.Join(facts, ", ") + ")"
		}
		fmt.Fprintf(w, "plugin: %s: %s\n", p.Name, state)
		if len(p.Creators) > 0 {
			fmt.Fprintf(w, "  creators: %s\n", strings.Join(p.Creators, ", "))
		}
		if p.Restarts > 0 {
			fmt.Fprintf(w, "  restarts: %d\n", p.Restarts)
		}
		if e := p.LastError; e != nil {
			fmt.Fprintf(w, "  last error: %s", e.Message)
			if e.PluginMessage != "" {
				fmt.Fprintf(w, " (the plugin said: %q)", e.PluginMessage)
			}
			fmt.Fprintln(w)
		}
	}
}

// printPairing writes pairing's state, when it is not off: Rex's has no
// line for off.
func (f serverFacts) printPairing(w io.Writer) {
	var p struct{ State, Error string }
	if json.Unmarshal(f.status.Pairing, &p) != nil || p.State == "" || p.State == "off" {
		return
	}
	fmt.Fprintf(w, "pairing: %s\n", p.State)
	if p.Error != "" {
		fmt.Fprintf(w, "  error: %s\n", p.Error)
	}
}

func whoamiCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "whoami",
		Short: "Show who the server takes you for, which server it is and where you are in it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			f, err := s.serverFacts()
			if err != nil {
				return err
			}
			// Where the command runs: the terminal's block, else the
			// session REX_SESSION names, while there is one.
			var here found
			for _, k := range [][2]string{{"block", "REX_BLOCK"}, {"session", "REX_SESSION"}} {
				if q := os.Getenv(k[1]); q != "" {
					if t, err := s.resolve([]string{k[0]}, nil, q); err == nil {
						here = t[0]
						break
					}
				}
			}
			w := cmd.OutOrStdout()
			st := f.status
			if asJSON {
				return printJSON(w, struct {
					Principal    json.RawMessage `json:"principal"`
					Account      string          `json:"account,omitempty"`
					Endpoint     string          `json:"endpoint"`
					PID          int             `json:"pid"`
					InstanceID   string          `json:"instance_id"`
					HostID       string          `json:"host_id,omitempty"`
					StartedAt    time.Time       `json:"started_at"`
					RexVersion   string          `json:"rex_version"`
					APIRevision  int             `json:"api_revision"`
					ExitEmpty    bool            `json:"exit_empty"`
					SessionCount int             `json:"session_count"`
					Tailscale    json.RawMessage `json:"tailscale,omitempty"`
					Pairing      json.RawMessage `json:"pairing,omitempty"`
					SessionID    string          `json:"session_id,omitempty"`
					WindowID     string          `json:"window_id,omitempty"`
					BlockID      string          `json:"block_id,omitempty"`
				}{f.who.Principal, f.who.Account, s.endpoint, st.PID, st.InstanceID, st.HostID, st.StartedAt,
					f.version.RexVersion, st.APIRevision, st.ExitEmpty, st.SessionCount, st.Tailscale,
					st.Pairing, here.SessionID, here.WindowID, here.BlockID})
			}
			f.print(w, s.endpoint, true)
			for _, l := range [][2]string{{"session", here.SessionID}, {"window", here.WindowID}, {"block", here.BlockID}} {
				fmt.Fprintf(w, "%s: %s\n", l[0], cmp.Or(l[1], "-"))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print it all as JSON")
	return cmd
}
