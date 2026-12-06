//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// cpCases are rex cp's cases (#32), copying between up, the server's
// side, and down, this machine's, both in the directory of the server's
// socket, as the server runs on this machine. What each leaves in up and
// down is compared, a staging directory left behind among it.
func cpCases() []cliCase {
	files := map[string]string{"src/a.txt": "hi\n", "src/sub/b": "x\n", "file": "f\n", "up/keep": "k\n", "down/keep": "k\n"}
	left := func(t *testing.T, c *Client) string {
		var st statusOut
		if err := c.Call("server.status", map[string]any{}, &st); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Dir(st.Listeners[0].Addresses[0])
		return "up:\n" + treeListing(filepath.Join(dir, "up")) + "down:\n" + treeListing(filepath.Join(dir, "down"))
	}
	cp := func(args ...string) cliCase { return cliCase{args: append([]string{"cp"}, args...), check: left} }
	here := func(args ...string) cliCase {
		cc := cp(args...)
		cc.env = func() []string { return []string{"PWD=<dir>"} }
		return cc
	}
	noSession := cp("<dir>/file", ":<dir>/up/")
	noSession.files = files
	first := cp("<dir>/file", ":<dir>/up/")
	// Of two sessions, neither the default, the copy takes one.
	first.setup = func(t *testing.T, c *Client) {
		catSession(t, c, "cp")
		catSession(t, c, "other")
	}
	return []cliCase{
		noSession,
		first,
		// what the arguments say
		cp(),
		cp("x"),
		cp("<dir>/file", "<dir>/down"),
		cp(":<dir>/a", ":<dir>/b"),
		cp(":<dir>/up/file", "<dir>/file", "<dir>/down"),
		cp("--bogus", "<dir>/file", ":<dir>/up/"),
		// up
		cp("<dir>/src", ":<dir>/up/"),
		cp("-r", "<dir>/src", "<dir>/file", ":<dir>/up/"),
		cp("<dir>/nosuch", ":<dir>/up/"),
		cp("<dir>/file", "<dir>/file", ":<dir>/up"),
		cp("<dir>/file", ":<dir>/up/nosuch/x"),
		cp("<dir>/file", ":<dir>/up/file/"),
		cp("-r", "<dir>/src", ":<dir>/up/file"),
		cp("--progress", "<dir>/file", ":<dir>/up/p"),
		cp("-s", "nosuch", "<dir>/file", ":<dir>/up/"),
		cp("-s", "cp", "<dir>/file", ":<dir>/up/s"),
		here("file", ":<dir>/up/rel"),
		// down
		cp(":<dir>/up/file", "<dir>/down/"),
		cp("-r", ":<dir>/up/src", ":<dir>/up/file", "<dir>/down/two"),
		cp(":<dir>/up/src", "<dir>/down"),
		cp("-r", ":<dir>/up/*", "<dir>/down"),
		cp(":<dir>/up/file", "<dir>/down/renamed"),
		cp(":<dir>/up/file", "<dir>/nosuch/x"),
		cp(":<dir>/up/file", "<dir>/file/"),
		cp("-r", ":<dir>/up/src", "<dir>/file"),
		cp("--progress", "-r", ":<dir>/up/src", "<dir>/down/q"),
		cp(":nosuch", "<dir>/down"),
		here(":<dir>/up/file", "down/rel"),
		// Each copy closed its block.
		{args: []string{"block", "ls", "-s", "cp"}},
		{args: []string{"block", "ls", "-s", "other"}},
	}
}

// treeListing lists what is below dir: each path, its mode, size,
// modification time, link and contents: a time within the last hour,
// which the copy did not set, is <now>.
func treeListing(dir string) string {
	var lines []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		fi, _ := os.Lstat(p)
		rel, _ := filepath.Rel(dir, p)
		when := fmt.Sprint(fi.ModTime().UnixNano())
		if time.Since(fi.ModTime()) < time.Hour {
			when = "<now>"
		}
		line := fmt.Sprintf("    %s %v %s", rel, fi.Mode(), when)
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			target, _ := os.Readlink(p)
			line += " -> " + target
		case fi.Mode().IsRegular():
			b, _ := os.ReadFile(p)
			line += fmt.Sprintf(" %q", b)
		}
		lines = append(lines, line)
		return nil
	})
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n"
}
