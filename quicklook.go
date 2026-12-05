package main

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/egoist/mygo/plugins/terminal"
)

// quickLook shows items in Quick Look's panel; tests put a stand-in in
// its place.
var quickLook = systemQuickLook

// webLink is a web address as a program prints it.
var webLink = regexp.MustCompile(`^https?://\S+$`)

// previewables are what Quick Look previews of a pane's text: each web
// link, and each file its words name, as a ⌘-click finds them, that
// resolve takes (a file here, from the pane's directory; a path that may
// be one, on a host), as it gives it, in the order they show, once each.
func previewables(text string, resolve func(string) (string, bool)) []string {
	var out []string
	add := func(s string) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	split := func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("\"'`<>|;,()[]{}", r) }
	for _, line := range strings.Split(text, "\n") {
		row := []rune(line)
		for i := range row {
			if split(row[i]) || i > 0 && !split(row[i-1]) {
				continue // not the start of a word
			}
			j := i
			for j < len(row) && !split(row[j]) {
				j++
			}
			if w := strings.TrimRight(string(row[i:j]), ".:!?"); webLink.MatchString(w) {
				add(w)
				continue
			}
			for _, p := range terminal.PathsAt(row, i) {
				if f, ok := resolve(p.Path); ok {
					add(f)
					break
				}
			}
		}
	}
	return out
}

// quickLookPane previews the files and web links the focused pane shows,
// as Quick Look does, or says there are none; a host's files are
// downloaded first.
func (a *App) quickLookPane() {
	t := a.tab()
	if t == nil || t.Focus == nil || t.Focus.term == nil {
		return
	}
	p := t.Focus
	top, rows, _ := p.term.Viewport()
	lines := make([]string, rows)
	for i := range lines {
		text, _ := p.term.Line(top + i)
		lines[i] = string(text)
	}
	text := strings.Join(lines, "\n")
	if a.remote != nil {
		a.quickLookRemote(p, previewables(text, func(f string) (string, bool) { return f, looksLikePath(f) }))
		return
	}
	items := previewables(text, localFiles(a.currentDir()))
	if len(items) == 0 {
		a.say("Nothing to preview", "No file or web link shows in the pane.")
		return
	}
	a.quickLookItems(items)
}

// localFiles resolves a path to a file here, from dir when relative,
// looking for each once; folders are none.
func localFiles(dir string) func(string) (string, bool) {
	seen := map[string]bool{}
	return func(f string) (string, bool) {
		f = expandPath(dir, f)
		if ok, done := seen[f]; done {
			return f, ok
		}
		st, err := os.Stat(f)
		seen[f] = err == nil && !st.IsDir()
		return f, seen[f]
	}
}

// maxRemotePreviews is how many of a host's files Quick Look looks for.
const maxRemotePreviews = 16

// quickLookRemote previews a host's pane: its web links, and copies of
// the files the host has of those its words may name.
func (a *App) quickLookRemote(p *Pane, found []string) {
	var links, paths []string
	for _, it := range found {
		if webLink.MatchString(it) {
			links = append(links, it)
		} else if len(paths) < maxRemotePreviews {
			paths = append(paths, it)
		}
	}
	if len(links)+len(paths) == 0 {
		a.say("Nothing to preview", "No file or web link shows in the pane.")
		return
	}
	a.say("Downloading for Quick Look", "")
	c, session, block, at := a.client, a.session, p.Block, a.hostName()+"\x00"+p.info.Dir
	go func() {
		items := links
		for _, f := range paths {
			if local, err := fetch(c, session, block, at, f); err == nil {
				items = append(items, local)
			}
		}
		a.update(func() {
			a.notice = nil
			if len(items) == 0 {
				a.say("Nothing to preview", "The host has none of the files the pane names.")
				return
			}
			a.quickLookItems(items)
		})
	}()
}
