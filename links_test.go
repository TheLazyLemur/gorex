package main

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// shown prints out with a command in the focused pane and waits for it
// to show at the start of a row, returning where it starts there, in
// DIPs, and the width of a cell.
func shown(t *testing.T, a *App, tt *ui.Tester, cmd, out string) (x, y, w float32) {
	t.Helper()
	printed(t, a, tt, cmd, out)
	p := a.tab().Focus
	col, row := -1, -1
	// Once the shell prompts again after it, so that nothing moves.
	waitFor(t, tt, out, func() bool {
		top, rows, _ := p.term.Viewport()
		crow, _ := p.term.CursorRow()
		if cursor, _ := p.term.Line(crow); !strings.Contains(string(cursor), testShell.prompt) {
			return false
		}
		for i := crow - top - 1; i >= 0 && i < rows; i-- {
			text, cols := p.term.Line(top + i)
			if at := strings.Index(string(text), out); at >= 0 && strings.HasPrefix(strings.TrimSpace(string(text)), out) {
				col, row = cols[len([]rune(string(text)[:at]))], i
				return true
			}
		}
		return false
	})
	// The cursor's cell, which input methods are told of, gives the grid.
	tt.Frame()
	caret, ok := tt.TextCaret()
	if !ok {
		t.Fatal("no text caret")
	}
	top, _, _ := p.term.Viewport()
	crow, ccol := p.term.CursorRow()
	return caret.X + float32(col-ccol)*caret.W, caret.Y + float32(row-(crow-top))*caret.H + caret.H/2, caret.W
}

// at is the point of the n-th cell after x, mid-cell.
func at(x, w float32, n int) float32 { return x + (float32(n)+0.5)*w }

// TestFileURLOfWindowsPath checks that a Windows path's file:// URL
// names its drive after a slash, and gives back the path.
func TestFileURLOfWindowsPath(t *testing.T) {
	// given
	// ... a path on a Windows drive
	path := "C:/dir/a b.txt"

	// when
	// ... it is made a file:// URL and read back
	link := fileURL(path)
	u, err := url.Parse(link)

	// then
	// ... the URL names no host, and its path is the path
	if link != "file:///C:/dir/a%20b.txt" || err != nil || u.Host != "" || pathOf(u) != path {
		t.Errorf("URL %q (%v), host %q, path %q", link, err, u.Host, pathOf(u))
	}
}

// TestLinkClick checks that ⌘-click opens a web link a program printed,
// a file it named relative to the pane's directory with a line number,
// and a file whose name has a space, unquoted, as ls prints it, through
// a pipeline whose first command ends before the rest, which leaves the
// terminal a while to a process group with none left; and that a row
// running docker links no file (story 97).
func TestLinkClick(t *testing.T) {
	// given
	// ... a pane in a folder holding notes.txt and My Notes.txt, and a stand-in for the browser
	// Made before the app, so that it goes after the shell in it has: Windows removes no folder a program is in.
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("notes"), 0o644)
	os.WriteFile(filepath.Join(dir, "My Notes.txt"), []byte("notes"), 0o644)
	browser := opened(t)
	p.term.Send([]byte(testShell.cd + dir + "\r"))
	waitFor(t, tt, "the pane's directory", func() bool { return samePath(p.info.Dir, dir) })

	// when
	// ... the pane prints a link, notes.txt:3, My Notes.txt and a docker command naming notes.txt, and each is ⌘-clicked
	x, y, w := shown(t, a, tt, standinLine(hexStep("see https://example.com/a?b=1.\n")), "see https://")
	tt.ClickAtWith(ui.Cmd, at(x, w, 8), y)
	link := next(t, tt, browser)
	x, y, w = shown(t, a, tt, standinLine(hexStep("error at notes.txt:3: x\n")), "error at")
	tt.ClickAtWith(ui.Cmd, at(x, w, 10), y)
	file := next(t, tt, browser)
	x, y, w = shown(t, a, tt, standinLine(hexStep("My Notes.txt\nnotes.txt\n"))+" | "+standinLine("sleep", "0.5", "cat"), "My Notes.txt")
	tt.ClickAtWith(ui.Cmd, at(x, w, 1), y)
	spaced := next(t, tt, browser)
	x, y, w = shown(t, a, tt, standinLine(hexStep("docker run notes.txt\n")), "docker run")
	tt.ClickAtWith(ui.Cmd, at(x, w, 12), y)
	tt.Frame()

	// then
	// ... the link, notes.txt and My Notes.txt opened, and the docker row selected instead
	if link != "https://example.com/a?b=1" {
		t.Errorf("opened %q for the link", link)
	}
	if file != fileURL(filepath.Join(dir, "notes.txt")) {
		t.Errorf("opened %q for notes.txt:3", file)
	}
	if spaced != fileURL(filepath.Join(dir, "My Notes.txt")) {
		t.Errorf("opened %q for My Notes.txt", spaced)
	}
	if len(browser) != 0 {
		t.Errorf("the docker row opened %q", <-browser)
	}
}

// TestLinkQuestions checks that ⌘-click on a link that starts another
// app, or on a file that could run code, asks first, and opens it only
// once the user says so (story 97).
func TestLinkQuestions(t *testing.T) {
	// given
	// ... a pane in a folder holding an executable script, and a stand-in for the browser
	// Made before the app, so that it goes after the shell in it has: Windows removes no folder a program is in.
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	os.WriteFile(filepath.Join(dir, "run.sh"), []byte("#!/bin/sh\n"), 0o755)
	browser := opened(t)
	p.term.Send([]byte(testShell.cd + dir + "\r"))
	waitFor(t, tt, "the pane's directory", func() bool { return samePath(p.info.Dir, dir) })

	// when
	// ... an ssh:// link is ⌘-clicked and opened, and run.sh is ⌘-clicked and cancelled
	x, y, w := shown(t, a, tt, standinLine(hexStep("go ssh://devbox/x\n")), "go ssh://")
	tt.ClickAtWith(ui.Cmd, at(x, w, 5), y)
	tt.Frame()
	asked := a.asking.title
	tt.Click("Open")
	tt.Frame()
	link := next(t, tt, browser)
	x, y, w = shown(t, a, tt, standinLine(hexStep("try run.sh\n")), "try run.sh")
	tt.ClickAtWith(ui.Cmd, at(x, w, 5), y)
	tt.Frame()
	script := a.asking.message
	tt.Click("Cancel")
	tt.Frame()

	// then
	// ... both asked, the link opened, and the script did not
	if asked != "Open this link in another app?" || link != "ssh://devbox/x" {
		t.Errorf("asked %q, opened %q", asked, link)
	}
	if script != "Opening this local target could execute code." || a.asking != nil || len(browser) != 0 {
		t.Errorf("asked %q for the script, question %+v, %d opened", script, a.asking, len(browser))
	}
}

// TestOpenURLFails checks that client.url.open answers whoever asked with
// the failure, in Rex's app's code and words, when the system can't open
// the link, as rex open does when a program's $BROWSER is GoRex.
func TestOpenURLFails(t *testing.T) {
	// given
	// ... the app, a system that can't open the link, and another client
	a, tt := newTestApp(t)
	was := openExternal
	openExternal = func(string) error { return errors.New("no handler") }
	t.Cleanup(func() { openExternal = was })
	other, err := rex.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	performed := make(chan error, 1)
	go func() {
		performed <- other.Call("client.perform", map[string]any{"client_id": a.client.ID, "action": "client.url.open", "args": map[string]any{"url": "https://example.com/x"}}, nil)
	}()

	// when
	// ... the app runs frames until it has answered
	var perr error
	waitFor(t, tt, "the answer", func() bool {
		select {
		case perr = <-performed:
			return true
		default:
			return false
		}
	})

	// then
	// ... the other client was told it failed, and the app says why
	var api *rex.APIError
	if !errors.As(perr, &api) || api.Code != rex.CodeInternal || api.Msg != "The system couldn’t open the link." {
		t.Errorf("client.url.open answered %v", perr)
	}
	if a.err != "The system couldn't open the link: no handler" {
		t.Errorf("the app shows %q", a.err)
	}
}

// TestLinkMenu checks that the context menu on a file a program printed
// opens it, copies its path and shows it in Finder (story 97).
func TestLinkMenu(t *testing.T) {
	// given
	// ... a pane in a folder holding notes.txt, which it prints, and stand-ins for the browser and Finder
	// Made before the app, so that it goes after the shell in it has: Windows removes no folder a program is in.
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("notes"), 0o644)
	browser := opened(t)
	var revealed []string
	was := showInFolder
	showInFolder = func(f string) { revealed = append(revealed, f) }
	t.Cleanup(func() { showInFolder = was })
	p.term.Send([]byte(testShell.cd + dir + "\r"))
	waitFor(t, tt, "the pane's directory", func() bool { return samePath(p.info.Dir, dir) })
	x, y, w := shown(t, a, tt, standinLine(hexStep("see notes.txt\n")), "see notes")
	choose := func(item string) []string {
		tt.RightClickAt(at(x, w, 5), y)
		tt.Frame()
		items := tt.Menu()
		if err := tt.ChooseMenuItem(item); err != nil {
			t.Fatalf("%v; menu %q", err, items)
		}
		tt.Frame()
		return items
	}

	// when
	// ... its menu's Open Link, Copy Link and Show in Finder are chosen
	items := choose("Open Link")
	file := next(t, tt, browser)
	choose("Copy Link")
	choose(showInFinder)

	// then
	// ... it opened, its path was copied and shown, and the terminal's own items followed
	want := filepath.Join(dir, "notes.txt")
	if file != fileURL(want) || tt.Clipboard() != want || !slices.Equal(revealed, []string{want}) {
		t.Errorf("opened %q, copied %q, shown %q", file, tt.Clipboard(), revealed)
	}
	if !slices.Equal(items[:3], []string{"Open Link", "Copy Link", showInFinder}) || !slices.Contains(items, "Copy") {
		t.Errorf("menu %q", items)
	}
}

// onHost shows a host in the app, a test server of its own, its pane in
// a folder holding notes.txt, last changed an hour ago, and setup.sh.
func onHost(t *testing.T) (*App, *ui.Tester, string) {
	t.Helper()
	// Made before the app, so that it goes after the shell in it has: Windows removes no folder a program is in.
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	a, tt := newTestApp(t)
	a.switchHost(putHost(t, "devbox", remoteServer(t)))
	waitFor(t, tt, "the host's shell", func() bool {
		p := a.tab()
		return a.remote != nil && p != nil && p.Focus.term != nil && strings.Contains(p.Focus.term.Text(), testShell.prompt)
	})
	notes := filepath.Join(dir, "notes.txt")
	os.WriteFile(notes, []byte("the host's notes"), 0o644)
	os.Chtimes(notes, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	os.WriteFile(filepath.Join(dir, "setup.sh"), []byte("echo hi\n"), 0o644)
	p := a.tab().Focus
	p.term.Send([]byte(testShell.cd + dir + "\r"))
	// Under a shell without line editing, as Linux's dash, the terminal echoes what is typed before the prompt comes back ahead of it.
	waitFor(t, tt, "the pane's directory", func() bool { return samePath(p.info.Dir, dir) })
	return a, tt, dir
}

// read is what a file:// URL's file holds.
func read(t *testing.T, link string) string {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(pathOf(u))
	return string(b)
}

// TestRemoteLinkClick checks that ⌘-click on a host's file opens a copy
// downloaded here, opens that copy again while the file is unchanged,
// keeps edits made to it when the file changes, asks before opening a
// script, and opens a loopback link through a forward of its port
// (stories 112, 114).
func TestRemoteLinkClick(t *testing.T) {
	// given
	// ... a host's pane in a folder holding notes.txt and setup.sh, a web server on the host's IPv6 loopback, and a stand-in for the browser
	a, tt, dir := onHost(t)
	web := hostWeb(t)
	port := web.Port()
	browser := opened(t)
	x, y, w := shown(t, a, tt, standinLine(hexStep("see notes.txt\n")), "see notes")
	click := func(n int) {
		// The notice the last copy raised may cover the row, at the top of
		// the window: it does under Linux's short /tmp, whose cd line
		// leaves the row high.
		run(a, "client.notice.dismiss", nil)
		tt.Frame()
		tt.ClickAtWith(ui.Cmd, at(x, w, n), y)
	}

	// when
	// ... notes.txt is ⌘-clicked twice, its copy edited and the file changed, then clicked again; then setup.sh and a loopback link
	click(5)
	first := next(t, tt, browser)
	held, opening := read(t, first), a.notice.title
	click(5)
	again := next(t, tt, browser)
	copied, _ := url.Parse(first)
	os.WriteFile(pathOf(copied), []byte("my edits"), 0o644)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("the host's new notes"), 0o644)
	os.Chtimes(filepath.Join(dir, "notes.txt"), time.Now().Add(-2*time.Hour), time.Now().Add(-2*time.Hour))
	click(5)
	changed := next(t, tt, browser)
	x, y, w = shown(t, a, tt, standinLine(hexStep("run setup.sh\n")), "run setup")
	click(5)
	waitFor(t, tt, "the question", func() bool { return a.asking != nil })
	asked := a.asking.title + ": " + a.asking.message
	tt.Click("Open Anyway")
	script := next(t, tt, browser)
	x, y, w = shown(t, a, tt, standinLine(hexStep("at "+web.String()+"/docs\n")), "at http")
	click(5)
	page := next(t, tt, browser)

	// then
	// ... the copy opened, then again, then a new copy beside the edited one; the script once asked; the page through a forward
	if held != "the host's notes" || again != first || opening != "Opened a copy of notes.txt" {
		t.Errorf("opened %q then %q, saying %q", first, again, opening)
	}
	if changed == first || read(t, changed) != "the host's new notes" || read(t, first) != "my edits" {
		t.Errorf("opened %q holding %q, the edited copy holding %q", changed, read(t, changed), read(t, first))
	}
	if asked != "setup.sh wasn’t opened: Opening it could run its code on "+thisComputer+"." || read(t, script) != "echo hi\n" {
		t.Errorf("asked %q, opened %q", asked, script)
	}
	if !strings.HasSuffix(page, ":"+port+"/docs") || getHere(t, page) != "page /docs" {
		t.Errorf("opened %q for the page", page)
	}
}

// TestRemotePreview checks that ⇧⌘-click on a host's file, and Quick
// Look on its pane, preview copies downloaded here (story 112).
func TestRemotePreview(t *testing.T) {
	// given
	// ... a host's pane in a folder holding notes.txt, which it names beside a web link, and a stand-in for Quick Look
	a, tt, _ := onHost(t)
	previews := make(chan []string, 4)
	was := quickLook
	quickLook = func(items []string) error { previews <- items; return nil }
	t.Cleanup(func() { quickLook = was })
	x, y, w := shown(t, a, tt, standinLine(hexStep(clearScreen+"see notes.txt or https://example.com/x\n")), "see notes")
	preview := func() []string {
		var got []string
		waitFor(t, tt, "a preview", func() bool {
			select {
			case got = <-previews:
				return true
			default:
				return false
			}
		})
		return got
	}

	// when
	// ... notes.txt is ⇧⌘-clicked, then Quick Look runs
	tt.ClickAtWith(ui.Cmd|ui.Shift, at(x, w, 5), y)
	clicked := preview()
	run(a, "client.quick_look", nil)
	pane := preview()

	// then
	// ... each previewed the copy here, Quick Look the link too
	if len(clicked) != 1 || read(t, fileURL(clicked[0])) != "the host's notes" {
		t.Errorf("previewed %q on the click", clicked)
	}
	if !slices.Equal(pane, []string{"https://example.com/x", clicked[0]}) {
		t.Errorf("previewed %q for the pane", pane)
	}
}
