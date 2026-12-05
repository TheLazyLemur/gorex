package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// webLink is a web address as a program prints it.
var webLink = regexp.MustCompile(`^https?://\S+$`)

// lineSuffix is the line and column a path may end in, as path:12:3.
var lineSuffix = regexp.MustCompile(`(:\d+){1,2}$`)

// previewables are what Quick Look previews of a pane's text: each web
// link, and each file a word names, from dir when relative, that
// exists, in the order they show, once each.
func previewables(text, dir string) []string {
	var out []string
	add := func(s string) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	words := strings.FieldsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("\"'`()[]{}<>|;,", r) })
	for _, w := range words {
		w = strings.TrimRight(w, ".:!?")
		if webLink.MatchString(w) {
			add(w)
			continue
		}
		p := expandPath(dir, lineSuffix.ReplaceAllString(w, ""))
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			add(filepath.Clean(p))
		}
	}
	return out
}

// quickLookPane previews the files and web links the focused pane shows,
// as Quick Look does, or says there are none.
// shortcut: mygo's terminal gives its whole text, not what shows: the
// pane's last screenful of lines stands for what shows, wrong once the
// pane is scrolled back; take the viewport when mygo gives it.
func (a *App) quickLookPane() {
	t := a.tab()
	if t == nil || t.Focus == nil || t.Focus.term == nil {
		return
	}
	lines := strings.Split(strings.TrimRight(t.Focus.term.Text(), "\n"), "\n")
	_, rows := t.Focus.term.Size()
	items := previewables(strings.Join(lines[max(len(lines)-rows, 0):], "\n"), a.currentDir())
	if len(items) == 0 {
		a.say("Nothing to preview", "No file or web link shows in the pane.")
		return
	}
	if err := quickLook(items); err != nil {
		a.err = "Quick Look: " + err.Error()
	}
}
