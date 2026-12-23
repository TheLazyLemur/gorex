package rexlua

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// runFS runs a script over a fresh folder, whose path is rex.args.dir, and
// returns what it returned as JSON, with the folder's path as %d, and what
// it warned.
func runFS(t *testing.T, source string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	args, _ := json.Marshal(map[string]string{"dir": dir})
	var warned bytes.Buffer
	s := NewScript(ScriptOptions{Source: []byte(source), Name: "fs.lua", Dir: ".", Args: args, Err: &warned})
	defer s.Close()
	got, err := s.Run()
	if err != nil {
		t.Fatal(err)
	}
	quoted, _ := json.Marshal(dir)
	return strings.ReplaceAll(string(got), strings.Trim(string(quoted), `"`), "%d"), warned.String()
}

// These are what Rex 1.1.0-preview.3 does, which preview.2, the Rex the
// differential tests run against, lacks.

func TestFSSymlinkAndRemove(t *testing.T) {
	// given
	// ... a file, a link to it, a link to nowhere, and a directory with a file in it
	// when
	// ... the links are made, looked at without following, and removed
	got, _ := runFS(t, `
		local fs, d = rex.fs, rex.args.dir
		fs.write(d .. "/file", "x")
		fs.mkdir(d .. "/full")
		fs.write(d .. "/full/f", "x")
		local out = {}
		local function add(...) local t = {} for i = 1, select("#", ...) do t[i] = tostring((select(i, ...))) end out[#out + 1] = t end
		add(fs.symlink(d .. "/file", d .. "/link"))
		add(fs.symlink("nowhere", d .. "/dangling"))
		add(fs.symlink(d .. "/file", d .. "/link"))
		add(fs.stat(d .. "/link").kind, fs.stat(d .. "/link", { follow = false }).kind, fs.stat(d .. "/dangling", { follow = false }).kind)
		add(fs.stat(d .. "/dangling"))
		add(fs.remove(d .. "/link"), fs.exists(d .. "/link"), fs.exists(d .. "/file"))
		add(fs.remove(d .. "/link"), fs.remove(d .. "/dangling"), fs.remove(d .. "/nothing"))
		add(fs.remove(d .. "/full"))
		add(select(2, pcall(fs.symlink, "x")), select(2, pcall(fs.symlink, 5, "y")), select(2, pcall(fs.symlink, "", "y")), select(2, pcall(fs.remove, 5)))
		return out`)

	// then
	// ... a link is made once, followed by stat unless told not to, and removed without its target; a missing path is removed already, and a directory with something in it is not
	want := `[["true"],["true"],["nil","%d/link: already exists"],["file","link","link"],["nil","%d/dangling: not found"],["true","false","true"],["true","true","true"],["nil","%d/full: not empty"],["fs.lua:16: rex.fs.symlink: path must be a string, not a nil","fs.lua:16: rex.fs.symlink: target must be a string, not a number","fs.lua:16: rex.fs.symlink: target must not be empty","fs.lua:16: rex.fs.remove: path must be a string, not a number"]]`
	if got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestFSMkdirExclusive(t *testing.T) {
	// given
	// ... a directory and a file
	// when
	// ... mkdir is exclusive over each, and over a new path with parents
	got, _ := runFS(t, `
		local fs, d = rex.fs, rex.args.dir
		fs.mkdir(d .. "/dir")
		fs.write(d .. "/file", "x")
		local out = {}
		local function add(...) local t = {} for i = 1, select("#", ...) do t[i] = tostring((select(i, ...))) end out[#out + 1] = t end
		add(fs.mkdir(d .. "/dir"), fs.mkdir(d .. "/dir", { exclusive = false }))
		add(fs.mkdir(d .. "/dir", { exclusive = true }))
		add(fs.mkdir(d .. "/file", { exclusive = true }))
		add(fs.mkdir(d .. "/a/b/c", { exclusive = true }), fs.exists(d .. "/a/b/c"))
		add(fs.mkdir(d .. "/a/b/c", { exclusive = true }))
		add(fs.mkdir(d .. "/file/x", { exclusive = true }))
		return out`)

	// then
	// ... only the exclusive ones refuse what is there
	want := `[["true","true"],["nil","%d/dir: already exists"],["nil","%d/file: already exists"],["true","true"],["nil","%d/a/b/c: already exists"],["nil","%d/file/x: not a directory"]]`
	if got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestFSOptionWarning(t *testing.T) {
	// given
	// ... calls that pass options their function does not know, two on one line
	// when
	// ... they run
	_, warned := runFS(t, `
		local fs, d = rex.fs, rex.args.dir
		fs.exists(d, { x = 1 })
		fs.mkdir(d .. "/m", { follow = false, y = 1, exclusive = true }) fs.mkdir(d .. "/n", { z = 1 })
		fs.stat(d, { follow = false })
		fs.stat(d, 5)`)

	// then
	// ... each place is warned of once, with its names sorted
	want := "warning fs.lua:3: rex.fs.exists: option \"x\" is not supported by this version of Rex and was ignored\n" +
		"warning fs.lua:4: rex.fs.mkdir: options \"follow\", \"y\" are not supported by this version of Rex and were ignored\n"
	if warned != want {
		t.Errorf("warned %q, want %q", warned, want)
	}
}
