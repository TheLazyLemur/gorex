package cli

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"gorex/internal/rexlua"
)

// rex open asks an app, on the machine the user sits at, to open URLs
// and files of this one with its client.url.open action. A file goes as
// a file:// URL, which the app downloads through the terminal; a
// localhost link the app forwards.

// scheme starts a URL: a letter, then one or more letters, digits, +, -
// or ., and a colon, so that, as in Rex, a drive's C: starts none.
var scheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]+:`)

func openCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "open URL|FILE...",
		Short: "Open URLs and files in the app of the machine the user sits at",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// Every argument is checked before anything opens, as in Rex.
			urls, err := openURLs(args)
			if err != nil {
				return err
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			app, why, scope, err := s.opener()
			if err != nil {
				return err
			}
			if g.verbose > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "rex open: using %s (%s), %s\n", shortID(app.ClientID), app.program(), why)
			}
			for _, u := range urls {
				if _, err := s.performBy(app, "client.url.open", map[string]any{"url": u}, scope, "cli"); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

// openURLs is what each argument opens: a file here, as a file:// URL of
// its absolute path, else a URL.
func openURLs(args []string) ([]string, error) {
	var out []string
	for _, a := range args {
		st, err := os.Stat(a)
		switch {
		case err == nil && st.IsDir():
			return nil, fmt.Errorf("%s is a directory, and only files can be opened", a)
		case err == nil:
			abs, err := filepath.Abs(a)
			if err != nil {
				return nil, fail(exitFailed, "%v", err)
			}
			// A Windows path, C:/x, gets the slash a URL's path starts with: file:///C:/x.
			path := filepath.ToSlash(abs)
			if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
			out = append(out, (&url.URL{Scheme: "file", Path: path}).String())
		case scheme.MatchString(a):
			out = append(out, a)
		default:
			return nil, fail(exitTarget, "%s: no such file, and not a URL", a)
		}
	}
	return out, nil
}

// blockOwner is the client that owns the block scope names, or none.
func (s *conn) blockOwner(scope rexlua.Scope) (string, error) {
	var blocks struct {
		Blocks []struct {
			BlockID string `json:"block_id"`
			Owner   string `json:"owner"`
		} `json:"blocks"`
	}
	if err := s.attach(scope.SessionID); err != nil {
		return "", err
	}
	if err := s.call("session.list_blocks", map[string]any{"session_id": scope.SessionID}, &blocks); err != nil {
		return "", err
	}
	for _, b := range blocks.Blocks {
		if b.BlockID == scope.BlockID {
			return b.Owner, nil
		}
	}
	return "", nil
}

// opener is the app that opens what rex open names, why, and the block
// it acts for: -C's or REX_CLIENT's, else the owner of REX_BLOCK's block,
// else of the default window's focused block, else the only app
// connected, as Rex's CLI picks.
func (s *conn) opener() (clientInfo, string, rexlua.Scope, error) {
	var list struct {
		Clients []clientInfo `json:"clients"`
	}
	if err := s.call("client.list", map[string]any{}, &list); err != nil {
		return clientInfo{}, "", rexlua.Scope{}, err
	}
	byID := func(id string) (clientInfo, bool) {
		i := slices.IndexFunc(list.Clients, func(c clientInfo) bool { return c.ClientID == id })
		if i < 0 {
			return clientInfo{}, false
		}
		return list.Clients[i], true
	}
	var scope rexlua.Scope
	var owner string
	answers, err := s.lookup([]string{"block"}, nil, "")
	if err != nil {
		return clientInfo{}, "", scope, err
	}
	if a := answers[0]; a.Status == "resolved" {
		scope = rexlua.Scope{SessionID: a.Target.SessionID, BlockID: a.Target.BlockID}
		if owner, err = s.blockOwner(scope); err != nil {
			return clientInfo{}, "", scope, err
		}
	}
	if query, flag := s.g.client, "--client"; query != "" || os.Getenv("REX_CLIENT") != "" {
		if query == "" {
			query, flag = os.Getenv("REX_CLIENT"), "REX_CLIENT"
		}
		t, err := s.resolve([]string{"client"}, nil, query)
		if err != nil {
			return clientInfo{}, "", scope, err
		}
		c, ok := byID(t[0].ClientID)
		if !ok {
			return clientInfo{}, "", scope, fail(exitTarget, "client %s is not connected", query)
		}
		return c, "named by " + flag, scope, nil
	}
	if c, ok := byID(owner); ok {
		return c, "the owner of block " + shortID(scope.BlockID), scope, nil
	}
	apps := slices.DeleteFunc(list.Clients, func(c clientInfo) bool { return c.Info.Kind != "app" })
	switch len(apps) {
	case 1:
		return apps[0], "the only app connected", scope, nil
	case 0:
		return clientInfo{}, "", scope, fail(exitFailed, "no app is connected to open them in")
	}
	// shortcut: the wording of this failure, and of the none above, are GoRex's; Rex's lists the apps. Match them when a case can connect several apps with no block to choose by.
	return clientInfo{}, "", scope, fail(exitFailed, "%d apps are connected and none is chosen by a block: name one with --client", len(apps))
}
