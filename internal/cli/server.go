package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"gorex/internal/rex"
)

func serverCmd(g *globals) *cobra.Command {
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
	}, serverStatusCmd(g))
	return cmd
}

// logPath is where a server that rex server start launches at endpoint
// logs, below the state directory dir, as Rex keeps its own: GoRex's
// directory when dir is empty.
func logPath(dir, endpoint string) string {
	if dir == "" {
		dir = rex.Dir()
	}
	sum := sha256.Sum256([]byte(endpoint))
	return filepath.Join(dir, "servers", hex.EncodeToString(sum[:])+".log")
}

func serverStatusCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show which server answers, and how it runs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := g.connect()
			var e *exitError
			if errors.As(err, &e) && e.code == exitUnreachable {
				// As Rex's, status reports a server it cannot reach as
				// not running, with status 1, and why on the next line.
				return &exitError{code: exitFailed, msg: "the server is not running", lines: []string{e.msg}}
			}
			if err != nil {
				return err
			}
			defer s.Close()
			f, err := s.serverFacts()
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if !asJSON {
				f.print(w, s.endpoint, false)
				return nil
			}
			// The log a server that rex server start launched keeps.
			log := logPath("", s.endpoint)
			if _, err := os.Stat(log); err != nil {
				log = ""
			}
			st := f.status
			return printJSON(w, struct {
				Endpoint     string            `json:"endpoint"`
				PID          int               `json:"pid"`
				InstanceID   string            `json:"instance_id"`
				HostID       string            `json:"host_id,omitempty"`
				StartedAt    time.Time         `json:"started_at"`
				RexVersion   string            `json:"rex_version"`
				APIRevision  int               `json:"api_revision"`
				ExitEmpty    bool              `json:"exit_empty"`
				SessionCount int               `json:"session_count"`
				LogPath      string            `json:"log_path"`
				Tailscale    json.RawMessage   `json:"tailscale,omitempty"`
				Listeners    []json.RawMessage `json:"listeners,omitempty"`
				You          json.RawMessage   `json:"you"`
			}{s.endpoint, st.PID, st.InstanceID, st.HostID, st.StartedAt, f.version.RexVersion, st.APIRevision,
				st.ExitEmpty, st.SessionCount, log, st.Tailscale, st.Listeners, f.who.Principal})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print it all as JSON")
	return cmd
}
