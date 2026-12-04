package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/spf13/cobra"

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
			fmt.Fprintf(w, "api: revision %d (supports %d to %d)\n", rex.APIRevision, rex.APIRevision, rex.APIRevision)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the version as JSON")
	return cmd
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
			var who struct {
				Principal json.RawMessage `json:"principal"`
				Account   string          `json:"account"`
			}
			var status struct {
				PID            int             `json:"pid"`
				InstanceID     string          `json:"instance_id"`
				HostID         string          `json:"host_id"`
				StartedAt      json.RawMessage `json:"started_at"`
				ExitEmpty      bool            `json:"exit_empty"`
				SessionCount   int             `json:"session_count"`
				Tailscale      json.RawMessage `json:"tailscale"`
				APIRevision    int             `json:"api_revision"`
				APIMinRevision int             `json:"api_min_revision"`
				Listeners      []struct {
					Endpoint  string `json:"endpoint"`
					Transport string `json:"transport"`
					Admission string `json:"admission"`
					Primary   bool   `json:"primary"`
				} `json:"listeners"`
			}
			var version struct {
				RexVersion string `json:"rex_version"`
			}
			for method, out := range map[string]any{"server.whoami": &who, "server.status": &status, "server.version": &version} {
				if err := s.call(method, map[string]any{}, out); err != nil {
					return err
				}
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
			var started time.Time
			if err := json.Unmarshal(status.StartedAt, &started); err != nil {
				return fail(exitFailed, "the server's start time %s: %v", status.StartedAt, err)
			}
			started = started.UTC()
			w := cmd.OutOrStdout()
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
					SessionID    string          `json:"session_id,omitempty"`
					WindowID     string          `json:"window_id,omitempty"`
					BlockID      string          `json:"block_id,omitempty"`
				}{who.Principal, who.Account, s.endpoint, status.PID, status.InstanceID, status.HostID, started,
					version.RexVersion, status.APIRevision, status.ExitEmpty, status.SessionCount, status.Tailscale,
					here.SessionID, here.WindowID, here.BlockID})
			}
			var p struct {
				Display   string `json:"display"`
				Transport string `json:"transport"`
			}
			var ts struct {
				State string `json:"state"`
			}
			json.Unmarshal(who.Principal, &p)
			json.Unmarshal(status.Tailscale, &ts)
			fmt.Fprintf(w, "you: %s over %s, acting as %s\n", p.Display, p.Transport, who.Account)
			fmt.Fprintf(w, "endpoint: %s\n", s.endpoint)
			for _, l := range status.Listeners {
				how := []string{l.Transport}
				if l.Admission != "" {
					how = append(how, l.Admission)
				}
				if l.Primary {
					how = append(how, "primary")
				}
				fmt.Fprintf(w, "listener: %s (%s)\n", l.Endpoint, strings.Join(how, ", "))
			}
			fmt.Fprintf(w, "pid: %d\ninstance: %s\nhost: %s\nstarted: %s\nversion: %s\n", status.PID, status.InstanceID, status.HostID, started.Format(time.RFC3339), version.RexVersion)
			fmt.Fprintf(w, "api: revision %d (supports %d to %d)\n", status.APIRevision, status.APIMinRevision, status.APIRevision)
			fmt.Fprintf(w, "exit-empty: %t\nsessions: %d\n", status.ExitEmpty, status.SessionCount)
			if ts.State != "" {
				fmt.Fprintf(w, "tailscale: %s\n", ts.State)
			}
			for _, l := range [][2]string{{"session", here.SessionID}, {"window", here.WindowID}, {"block", here.BlockID}} {
				fmt.Fprintf(w, "%s: %s\n", l[0], cmp.Or(l[1], "-"))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print it all as JSON")
	return cmd
}

func serverCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run and look after GoRex's server",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "run",
		Short: "Run GoRex's server in the foreground until it stops",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := rex.Serve(); err != nil {
				return fail(exitFailed, "%v", err)
			}
			return nil
		},
	})
	return cmd
}
