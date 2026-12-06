package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"gorex/internal/rex"
)

// rex cp copies files and directories between this machine and a server,
// through an fs block it makes there and closes once done. Each side
// takes a tar into a staging directory beside the destination and moves
// it in place only once all of it arrived.

func cpCmd(g *globals) *cobra.Command {
	var recursive, progress bool
	var session string
	cmd := &cobra.Command{
		Use:   "cp [-r] SOURCE... DEST",
		Short: "Copy files to or from a server",
		Long: `Copy files and directories between this machine and a server.

A path on the server starts with a colon, for the server --server names or
the default one, or with a known host's label and a colon, as in scp:

  rex cp report.pdf :docs/
  rex -S build cp ':out/*.tar.gz' .
  rex cp -r ./site web:/var/www/

Either every source is on the server, or the destination is. A path there
is from the home directory unless it is absolute, and a leading ~ is the
home directory too. Patterns of *, ? and [...] are the server's to match,
so quote them. A directory needs -r.

The destination follows cp's rules: a directory takes the sources inside
it; otherwise one source takes its name. A file replaces a file, and a
directory merges into one already there. A file where a directory is, or
the reverse, stops the copy before anything changes, and nothing appears
until all of the copy has arrived. Permissions and modification times are
kept, ownership is not. A source that is a symbolic link is followed; links
inside a directory are copied as links, and devices, FIFOs and sockets
inside one are skipped.

A server started with --no-fs has no fs block, and copies nothing.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return g.cp(cmd.ErrOrStderr(), args, recursive, progress, session)
		},
	}
	f := cmd.Flags()
	f.BoolVarP(&recursive, "recursive", "r", false, "copy directories and everything in them")
	f.BoolVar(&progress, "progress", false, "show how far the copy has got, on standard error")
	f.StringVarP(&session, "session", "s", "", "keep the copy's block in session `SESSION`")
	helpHere(cmd)
	return cmd
}

// remotePath reads arg as a path on a server: after a colon, on the
// default server, or after a known host's label and a colon, on that
// host; else it is a path here.
func (g *globals) remotePath(arg string) (label, path string, ok bool) {
	if path, ok := strings.CutPrefix(arg, ":"); ok {
		return "", path, true
	}
	label, path, ok = strings.Cut(arg, ":")
	if ok && label != "" && !strings.ContainsRune(label, '/') {
		if _, known := g.findHost(label); known {
			return label, path, true
		}
	}
	return "", arg, false
}

func (g *globals) cp(stderr io.Writer, args []string, recursive, showProgress bool, session string) error {
	if len(args) < 2 {
		return usageError{"give at least one source and a destination"}
	}
	srcs, dest := args[:len(args)-1], args[len(args)-1]
	label, destPath, up := g.remotePath(dest)
	var paths []string
	for i, src := range srcs {
		l, p, remote := g.remotePath(src)
		switch {
		case up && remote:
			return usageError{"the sources and the destination are all on a server; rex cp copies between this machine and one server"}
		case !up && !remote:
			return usageError{"nothing here is on a server; write a server's path as :path, or as label:path for a known host"}
		case !up && i > 0 && l != label:
			return usageError{"the sources are on different servers; rex cp copies from one at a time"}
		}
		if !up {
			label = l
		}
		paths = append(paths, p)
	}
	if label != "" {
		if g.server != "" && g.server != label {
			return usageError{fmt.Sprintf("--server names %s but the path names %s; give one, and write the path as :path", g.server, label)}
		}
		g.server = label
	}
	// What goes up is checked before anything connects.
	var tree *rex.Tree
	if up {
		t, err := rex.CollectTree(paths, recursive)
		if err != nil {
			return copyFailure(err)
		}
		tree = t
	}

	s, err := g.connect()
	if err != nil {
		return err
	}
	defer s.Close()
	sid, block, err := s.fsBlock(session)
	if err != nil {
		return err
	}
	defer s.call("block.close", map[string]any{"session_id": sid, "block_id": block}, nil)
	// Interrupted, it closes its block and ends, as Rex's.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := func() { cancel() }
	g.interrupt.Store(&stop)
	p := &progress{w: stderr, tty: isTerminal(os.Stderr)}
	show := func(rex.Counts) {}
	if showProgress {
		show = func(n rex.Counts) { p.show(n, false) }
	}
	begin, done := context.WithTimeout(ctx, g.timeout)
	if up {
		p.total = tree.Counts
		var ticket string
		ticket, err = s.BeginUpload(begin, sid, block, destPath, tree)
		done()
		if err == nil {
			err = s.SendTree(ctx, ticket, tree, show)
		}
	} else {
		var d rex.Download
		d, err = s.BeginDownload(begin, sid, block, paths, recursive)
		done()
		p.total = d.Counts
		if err == nil {
			err = s.ReceiveTree(ctx, d, dest, show)
		}
	}
	switch {
	case ctx.Err() != nil:
		return fail(exitInterrupted, "interrupted")
	case err != nil:
		return copyFailure(err)
	case showProgress:
		p.show(p.total, true)
	}
	return nil
}

// fsBlock makes the fs block a copy goes through, in -s's session or the
// default one, attached to it: the first of several, as Rex's takes.
func (s *conn) fsBlock(session string) (sid, block string, err error) {
	r, err := s.lookup([]string{"session"}, nil, session)
	switch {
	case err != nil:
		return "", "", err
	case r[0].Status == "resolved":
		sid = r[0].Target.SessionID
	case session == "" && r[0].Status == "ambiguous":
		sid = r[0].Candidates[0].SessionID
	case session == "":
		return "", "", fail(exitTarget, "the server has no session to hold the copy's block; create one with rex new")
	default:
		return "", "", r[0].failure([]string{"session"})
	}
	if err := s.attach(sid); err != nil {
		return "", "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.g.timeout)
	defer cancel()
	var out struct {
		BlockID string `json:"block_id"`
	}
	err = s.CallContext(ctx, "session.new_block", map[string]any{"session_id": sid, "flavor": rex.FSFlavor, "options": map[string]any{"working_dir": "~"}, "label": "rex cp"}, &out)
	var api *rex.APIError
	if errors.As(err, &api) {
		code := exitFailed
		if api.Status == 404 {
			code = exitTarget
		}
		// The request is the connection's third, after target.resolve and session.attach.
		return "", "", fail(code, "creating the fs block (an older server, or one started with --no-fs, has none): stream response \"control-3\" failed: %s (status=%d code=%s)", api.Msg, api.Status, api.Code)
	}
	if err != nil {
		return "", "", fail(exitFailed, "session.new_block: %v", err)
	}
	return sid, out.BlockID, nil
}

// copyFailure is how a copy that failed ends the command: one that broke
// a rule here as a usage error, one the server refused with its message.
func copyFailure(err error) error {
	var rule rex.RuleError
	var api *rex.APIError
	switch {
	case errors.As(err, &rule):
		return usageError{err.Error()}
	case errors.As(err, &api):
		return fail(exitFailed, "%s", api.Msg)
	}
	return fail(exitFailed, "%v", err)
}

// progress shows how far a copy has got: on a terminal, one line redrawn
// ten times a second, else a line every five seconds, and the last line
// once it is done.
type progress struct {
	w     io.Writer
	tty   bool
	total rex.Counts
	at    time.Time // when it last showed
	width int       // of the line a terminal shows
}

func (p *progress) show(n rex.Counts, last bool) {
	every := 5 * time.Second
	if p.tty {
		every = 100 * time.Millisecond
	}
	if !last && !p.at.IsZero() && time.Since(p.at) < every {
		return
	}
	p.at = time.Now()
	line := fmt.Sprintf("%s / %s, %d / %d entries", sizeOf(n.Size), sizeOf(p.total.Size), n.Entries, p.total.Entries)
	if !p.tty {
		fmt.Fprintln(p.w, line)
		return
	}
	fmt.Fprintf(p.w, "\r%s%s", line, strings.Repeat(" ", max(p.width-len(line), 0)))
	p.width = len(line)
	if last {
		fmt.Fprintln(p.w)
	}
}

// sizeOf is n bytes as Rex's progress shows them: bytes, then KiB,
// MiB, GiB or TiB to one decimal place.
func sizeOf(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	v, unit := float64(n)/1024, "KiB"
	for _, u := range []string{"MiB", "GiB", "TiB"} {
		if v < 1024 {
			break
		}
		v, unit = v/1024, u
	}
	return fmt.Sprintf("%.1f %s", v, unit)
}
