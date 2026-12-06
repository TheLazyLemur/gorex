package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// A terminal's links, as Rex's (stories 97, 112, 114): ⌘-click opens a
// link, or a file a program printed, from the pane's directory; ⇧⌘-click
// previews it in Quick Look; the context menu opens or copies it, and
// shows a file in Finder. On a remote host a file is downloaded first,
// keeping what was edited of an earlier copy, and a localhost link opens
// through a forward of its port. openLink is the one place a link opens,
// for a click and for client.url.open alike.

// showInFolder shows a file in the system's file manager; tests put a
// stand-in in its place.
var showInFolder = mygo.Shell.ShowItemInFolder

// showInFinder names Show in Finder, as the file manager is called.
var showInFinder = map[bool]string{true: "Show in Finder", false: "Show in Folder"}[runtime.GOOS == "darwin"]

// thisComputer is what the questions call the machine the app runs on.
var thisComputer = map[bool]string{true: "this Mac", false: "this computer"}[runtime.GOOS == "darwin"]

// clicked is what a click on a pane's terminal is on: a link, a file
// here, or the paths of the host it may be, first first.
type clicked struct {
	url    string
	local  string
	remote []string
}

// text is what Copy Link copies.
func (k clicked) text() string {
	switch {
	case k.url != "":
		return k.url
	case k.local != "":
		return k.local
	}
	return k.remote[0]
}

// file is the file here a click is on, a path or a file:// link, or "".
func (k clicked) file() string {
	if u, err := url.Parse(k.url); err == nil && u.Scheme == "file" && k.url != "" {
		return pathOf(u)
	}
	return k.local
}

// resolve finds what a click on a pane is on: its link; else, here, the
// first of its paths that names a file or folder, a relative one from the
// pane's directory; else, on a host, its paths that look like one, which
// only the host can look for.
func (a *App) resolve(p *Pane, c terminal.Click) (clicked, bool) {
	if c.URL != "" {
		return clicked{url: c.URL}, true
	}
	if a.remote != nil {
		var paths []string
		for _, cand := range c.Paths {
			if looksLikePath(cand.Path) && !slices.Contains(paths, cand.Path) {
				paths = append(paths, cand.Path)
			}
		}
		return clicked{remote: paths}, len(paths) > 0
	}
	for _, cand := range c.Paths {
		if p.info.Dir == "" && !filepath.IsAbs(cand.Path) && !strings.HasPrefix(cand.Path, "~") {
			continue // relative, with no directory to be relative to
		}
		if f := expandPath(p.info.Dir, cand.Path); exists(f) {
			return clicked{local: f}, true
		}
	}
	return clicked{}, false
}

func exists(f string) bool {
	_, err := os.Stat(f)
	return err == nil
}

// pathLike is a name with an extension, as main.go.
var pathLike = regexp.MustCompile(`^[^.\s][^\s]*\.[A-Za-z0-9]{1,12}$`)

// looksLikePath reports whether a word of a remote host's terminal may
// name a file there: one with a slash, starting at the home or a dot, or
// a name with an extension.
//
// shortcut: Rex's app links a remote path it has not looked for (its
// "unverified" paths) by a rule not checked; this one is GoRex's, and a
// spaced or quoted remote path is not one. Look for them with list_dir
// if that matters.
func looksLikePath(s string) bool {
	return !strings.ContainsAny(s, " \t") && (strings.Contains(s, "/") || strings.HasPrefix(s, "~") || pathLike.MatchString(s))
}

// clickLink takes a ⌘-click on a pane's terminal: ⇧ previews what it is
// on, else it opens. It reports whether the click was on a link or a
// file, else the click selects.
func (a *App) clickLink(p *Pane, c terminal.Click) bool {
	k, ok := a.resolve(p, c)
	if !ok {
		return false
	}
	switch {
	case c.Shift:
		a.preview(p, k)
	case k.url != "":
		a.openLink(k.url, ignore)
	case k.local != "":
		a.openLink(fileURL(k.local), ignore)
	default:
		a.openRemote(p, k.remote, false)
	}
	return true
}

// linkMenu puts a link's items on the terminal's context menu: Open Link,
// Copy Link, and Show in Finder for a file here.
func (a *App) linkMenu(p *Pane, m *ui.Menu, c terminal.Click) {
	k, ok := a.resolve(p, c)
	if !ok {
		return
	}
	if m.Item("Open Link").Chosen() {
		c.Shift = false
		a.clickLink(p, c)
	}
	if m.Item("Copy Link").Chosen() {
		a.services.WriteClipboard(k.text())
	}
	if f := k.file(); f != "" && a.remote == nil {
		if m.Item(showInFinder).Chosen() {
			showInFolder(f)
		}
	}
	m.Separator()
}

// fileURL is the file:// URL of f: a Windows path's after a slash, as
// file:///C:/dir names C:\dir.
func fileURL(f string) string {
	p := filepath.ToSlash(f)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return (&url.URL{Scheme: "file", Path: p}).String()
}

// pathOf is the path a file:// URL names: a Windows one without the slash
// before its drive.
func pathOf(u *url.URL) string {
	if len(u.Path) > 2 && u.Path[0] == '/' && u.Path[2] == ':' {
		return u.Path[1:]
	}
	return u.Path
}

// openURL is client.url.open.
func (a *App) openURL(args map[string]any, done func(error)) {
	raw, _ := args["url"].(string)
	a.openLink(raw, done)
}

// ignore is done for an open nobody waits on.
func ignore(error) {}

// openLink opens a link, the one place a link opens: web, mail and file
// links with the system's handler, a file that could run code once the
// user says so, and any other link, which starts another app, as Links
// That Open Apps says: asking first unless its scheme is trusted. On a remote host a localhost link opens through a
// forward of its port, and a file:// one as a copy downloaded through
// the focused terminal. done has whether the system opened a link it
// opens straight away; any other open is done once begun.
func (a *App) openLink(raw string, done func(error)) {
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Scheme == "":
		a.err = fmt.Sprintf("Couldn't open %q: not a URL", raw)
	case a.remote != nil && u.Scheme == "file":
		if t := a.tab(); t != nil && t.Focus != nil {
			a.openRemote(t.Focus, []string{pathOf(u)}, false)
		} else {
			a.err = "Couldn't open " + pathOf(u) + ": no terminal to download it through"
		}
	case a.remote != nil && (u.Scheme == "http" || u.Scheme == "https") && loopback(u.Hostname()):
		a.forwardPort(raw)
	case u.Scheme == "file" && runsCode(pathOf(u)):
		a.ask("Open “"+filepath.Base(pathOf(u))+"”?", "Opening this local target could execute code.", []string{"Cancel", "Open"}, func(i int) {
			if i == 1 {
				a.openOut(raw, ignore)
			}
		})
	case slices.Contains([]string{"http", "https", "mailto", "file"}, u.Scheme),
		prefs.LinkApps == "always", slices.Contains(prefs.TrustedLinks, u.Scheme):
		a.openOut(raw, done)
		return
	case prefs.LinkApps == "never":
		a.say("Link not opened", "Links That Open Apps is set to Never Open.")
	default:
		// Links That Open Apps' Ask First: Always Open trusts the scheme.
		a.ask("Open this link in another app?", raw+"\n\nLinks that open other apps need confirmation.", []string{"Cancel", "Always Open", "Open"}, func(i int) {
			if i == 1 {
				prefs.TrustedLinks = append(prefs.TrustedLinks, u.Scheme)
				saveSettings()
			}
			if i > 0 {
				a.openOut(raw, ignore)
			}
		})
	}
	done(nil)
}

// trustedLinks lists the schemes Always Open trusted, each with a button
// that removes it.
func (w *settingsWindow) trustedLinks(c *ui.Context, k *colors) {
	ui.Column(c).Gap(6).AlignItems(ui.End).Children(func() {
		if len(prefs.TrustedLinks) == 0 {
			ui.Text(c, "No trusted links").FontSize(12.5).TextColor(k.textMuted)
		}
		for _, s := range slices.Clone(prefs.TrustedLinks) {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, s+"://").FontSize(12.5).TextColor(k.textMuted)
				if ui.Button(c, "Remove").Label("Remove " + s).Clicked() {
					prefs.TrustedLinks = slices.DeleteFunc(prefs.TrustedLinks, func(x string) bool { return x == s })
					saveSettings()
				}
			})
		}
	})
}

// openOut opens a link with the system's handler, saying so when it
// can't, then calls done on the main thread with Rex's app's failure.
func (a *App) openOut(raw string, done func(error)) {
	go func() {
		err := openExternal(raw)
		a.update(func() {
			if err != nil {
				a.err = "The system couldn't open the link: " + err.Error()
				done(errors.New("The system couldn’t open the link."))
				return
			}
			done(nil)
		})
	}()
}

// preview shows what a ⇧⌘-click is on in Quick Look: a web link, a file
// here, or a copy of the host's file.
func (a *App) preview(p *Pane, k clicked) {
	u, _ := url.Parse(k.url)
	switch {
	case k.remote != nil:
		a.openRemote(p, k.remote, true)
	case a.remote != nil && u != nil && u.Scheme == "file":
		a.openRemote(p, []string{pathOf(u)}, true)
	case k.file() != "":
		a.quickLookItems([]string{k.file()})
	case u != nil && (u.Scheme == "http" || u.Scheme == "https"):
		a.quickLookItems([]string{k.url})
	default:
		a.say("Nothing to preview", "Quick Look previews web links and files.")
	}
}

func (a *App) quickLookItems(items []string) {
	if err := quickLook(items); err != nil {
		a.err = "Quick Look: " + err.Error()
	}
}

// openRemote downloads the first of paths the host has, from the pane's
// directory there, and opens the copy, or previews it.
func (a *App) openRemote(p *Pane, paths []string, preview bool) {
	c, session, block, at := a.client, a.session, p.Block, a.hostName()+"\x00"+p.info.Dir
	go func() {
		got, err := fetchFirst(c, session, block, at, paths)
		a.update(func() {
			switch {
			case err != nil:
				a.err = fmt.Sprintf("Couldn't download %s: %v", paths[0], err)
			case preview:
				a.quickLookItems([]string{got})
			default:
				a.openCopy(got)
			}
		})
	}()
}

// fetchFirst downloads the first of paths a host's terminal has.
func fetchFirst(c *rex.Client, session, block, at string, paths []string) (string, error) {
	var err error
	for _, f := range paths {
		var local string
		if local, err = fetch(c, session, block, at, f); err == nil {
			return local, nil
		}
	}
	return "", err
}

// openCopy opens a copy of a host's file, saying so with Show in Finder,
// but asks first for a file that could run code or change settings here,
// as Rex's app does.
func (a *App) openCopy(local string) {
	name := filepath.Base(local)
	if why := risk(local); why != "" {
		a.ask(name+" wasn’t opened", why, []string{"Cancel", showInFinder, "Open Anyway"}, func(i int) {
			switch i {
			case 1:
				showInFolder(local)
			case 2:
				a.openOut(fileURL(local), ignore)
			}
		})
		return
	}
	a.openOut(fileURL(local), ignore)
	a.say("Opened a copy of "+name, "")
	a.notice.button, a.notice.run = showInFinder, func() { showInFolder(local) }
}

// copyOf is a copy of a host's file in the app's downloads: where it is,
// the file's version when downloaded, and the copy's time and size then,
// which tell whether it was edited since.
type copyOf struct {
	local   string
	version string
	mod     time.Time
	size    int64
}

// copies are the copies made, by host and the file's absolute path
// there; seen gives that path of one printed in a terminal, by host, the
// terminal's directory and the path as printed, so that the next download
// can name the copy's version.
//
// shortcut: they are kept while the app runs; after a restart a file
// goes to a new folder again.
var copies = struct {
	sync.Mutex
	m    map[string]copyOf
	seen map[string]string
}{m: map[string]copyOf{}, seen: map[string]string{}}

// fetch downloads a host's file through a terminal block into a folder
// of the app's downloads, without overwriting edits: while the file is
// unchanged its copy is opened again, edited or not; a changed file
// replaces a copy still as downloaded, else goes to a new folder. at is
// the host and the block's directory there.
func fetch(c *rex.Client, session, block, at, remote string) (string, error) {
	host := at[:strings.IndexByte(at, 0)]
	seenKey := at + "\x00" + remote
	copies.Lock()
	prev, had := copies.m[host+"\x00"+copies.seen[seenKey]]
	copies.Unlock()
	ifNone := ""
	if had && exists(prev.local) {
		ifNone = prev.version
	}
	base := filepath.Join(rex.Dir(), "downloads")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(base, ".partial-")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	got, err := c.Download(ctx, session, block, remote, ifNone, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	key := host + "\x00" + got.Path
	copies.Lock()
	copies.seen[seenKey] = got.Path
	prev, had = copies.m[key]
	copies.Unlock()
	st, err := os.Stat(prev.local)
	kept := had && err == nil
	switch {
	case kept && (got.NotModified || got.Version != "" && got.Version == prev.version):
		return prev.local, nil
	case got.NotModified:
		return "", fmt.Errorf("the copy of %s is gone", got.Path)
	}
	dir := filepath.Dir(prev.local)
	if !kept || !st.ModTime().Equal(prev.mod) || st.Size() != prev.size {
		// None yet, or one edited since: a folder of the file's own.
		if dir, err = os.MkdirTemp(base, ""); err != nil {
			return "", err
		}
	}
	local := filepath.Join(dir, filepath.Base(got.Name))
	if err := os.Rename(f.Name(), local); err != nil {
		return "", err
	}
	if st, err = os.Stat(local); err != nil {
		return "", err
	}
	copies.Lock()
	copies.m[key] = copyOf{local: local, version: got.Version, mod: st.ModTime(), size: st.Size()}
	copies.Unlock()
	return local, nil
}

// codeExts are files that run their code as they open: scripts, as the
// shell-script types and the Python and Java launchers Rex's app names,
// and apps, installers and automations.
var codeExts = []string{".sh", ".bash", ".zsh", ".csh", ".ksh", ".tcsh", ".command", ".tool", ".py", ".pyw", ".jar", ".app", ".pkg", ".mpkg", ".scpt", ".scptd", ".applescript", ".workflow", ".terminal", ".exe", ".bat", ".cmd", ".ps1", ".msi"}

// runsCode reports whether opening a file here could run code: one of
// codeExts, or a file marked executable, or starting with #! or a
// program's magic number.
func runsCode(f string) bool {
	if slices.Contains(codeExts, strings.ToLower(filepath.Ext(f))) {
		return true
	}
	st, err := os.Stat(f)
	if err != nil || st.IsDir() {
		return false
	}
	if st.Mode()&0o111 != 0 && runtime.GOOS != "windows" {
		return true
	}
	head := make([]byte, 4)
	if r, err := os.Open(f); err == nil {
		r.Read(head)
		r.Close()
	}
	for _, magic := range []string{"#!", "\x7fELF", "MZ", "\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe"} {
		if bytes.HasPrefix(head, []byte(magic)) {
			return true
		}
	}
	return false
}

// risk is why opening a copy of a host's file here may do harm, in Rex's
// app's words, or "".
func risk(local string) string {
	switch ext := strings.ToLower(filepath.Ext(local)); {
	case ext == ".mobileconfig":
		return "Opening it would start installing a profile that changes " + thisComputer + "’s settings."
	case slices.Contains([]string{".webloc", ".inetloc", ".fileloc", ".url", ".lnk"}, ext):
		return "Opening it could open any app or file it points to on " + thisComputer + "."
	case runsCode(local):
		return "Opening it could run its code on " + thisComputer + "."
	}
	return ""
}
