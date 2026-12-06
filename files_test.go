package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// catting starts typing a command that writes out the files it names at
// the focused pane's shell prompt, for the paths a test sends to finish,
// and returns the pane.
func catting(t *testing.T, a *App, tt *ui.Tester) *Pane {
	t.Helper()
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	p.term.Send([]byte(standinLine("files") + " "))
	waitFor(t, tt, "the command typed", func() bool { return strings.HasSuffix(strings.TrimSpace(p.term.Text()), " files") })
	return p
}

// filesIn writes files of the contents given, by name, to a new folder,
// and returns their paths in order.
func filesIn(t *testing.T, names ...string) []string {
	t.Helper()
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	var paths []string
	for _, n := range names {
		f := filepath.Join(dir, n)
		if err := os.WriteFile(f, []byte("<"+n+">"), 0o644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, f)
	}
	return paths
}

// middle is the middle of a pane's card.
func middle(p *Pane) (float32, float32) { return p.bounds.X + p.bounds.W/2, p.bounds.Y + p.bounds.H/2 }

// TestPasteFiles checks that pasting the clipboard's files types their
// paths, as the system's shells read them, and that pasting an image alone types the path of
// a file holding it, as Rex's terminals do (story 99).
func TestPasteFiles(t *testing.T) {
	// given
	// ... a shell with a command typed, two files on the clipboard, one with a space and a quote in its name
	a, tt := newTestApp(t)
	was := pastedDir
	pastedDir = t.TempDir()
	t.Cleanup(func() { pastedDir = was })
	p := catting(t, a, tt)
	tt.SetClipboard("a b's.txt\nc.txt")
	tt.SetClipboardFiles(filesIn(t, "a b's.txt", "c.txt")...)

	// when
	// ... the pane is middle-clicked to paste, then, with an image alone on the clipboard, pasted again and run
	tt.MiddleClickAt(middle(p))
	tt.SetClipboard("")
	tt.SetClipboardFiles()
	tt.SetClipboardImage([]byte("png-bytes"))
	tt.MiddleClickAt(middle(p))
	waitFor(t, tt, "the image's path", func() bool { return strings.Contains(p.term.Text(), "image.png") })
	p.term.Send([]byte("\r"))

	// then
	// ... the command read both files and the image's file, under the pasted images' folder
	waitFor(t, tt, "cat's output", func() bool { return strings.Contains(p.term.Text(), "<a b's.txt><c.txt>png-bytes") })
	if images, _ := filepath.Glob(filepath.Join(pastedDir, "*", "image.png")); len(images) != 1 {
		t.Errorf("pasted images %q", images)
	}
}

// TestDropFiles checks that files dropped on a pane, or chosen with
// Insert File…, have their paths typed there.
func TestDropFiles(t *testing.T) {
	// given
	// ... a shell with a command typed, and Insert File… choosing a file
	a, tt := newTestApp(t)
	p := catting(t, a, tt)
	chosen := filesIn(t, "chosen.txt")
	was := chooseFiles
	chooseFiles = func(*mygo.Window) ([]string, error) { return chosen, nil }
	t.Cleanup(func() { chooseFiles = was })

	// when
	// ... a file is dropped on the pane, Insert File… runs, and the line runs
	x, y := middle(p)
	took := tt.DropFiles(x, y, filesIn(t, "dropped file.txt")...)
	run(a, "pane.insert_file", nil)
	waitFor(t, tt, "the chosen file's path", func() bool { return strings.Contains(p.term.Text(), "chosen.txt") })
	p.term.Send([]byte("\r"))

	// then
	// ... the pane took the drop, and the command read both files
	waitFor(t, tt, "cat's output", func() bool { return strings.Contains(p.term.Text(), "<dropped file.txt><chosen.txt>") })
	if !took {
		t.Error("the pane did not take the drop")
	}
}

// TestRemoteUpload checks that files dropped on a host's pane upload to
// the host, which types the paths they landed at, and that a folder or a
// file over Rex's 100 MiB is refused before anything goes (story 112).
func TestRemoteUpload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a host types the paths its uploads landed at escaped with backslashes, for a POSIX shell, as Rex's does; cmd.exe, a Windows host's shell here, reads them as folders")
	}
	// given
	// ... a host's shell with a command typed, two files, a folder, and a file of 100 MiB and a byte
	a, tt, _ := onHost(t)
	p := catting(t, a, tt)
	files := filesIn(t, "one.txt", "two.txt")
	big := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(big, nil, 0o644); err != nil || os.Truncate(big, rex.MaxUpload+1) != nil {
		t.Fatal("no big file")
	}

	// when
	// ... the folder and the big file are dropped, then the two files, and the line runs
	x, y := middle(p)
	tt.DropFiles(x, y, t.TempDir())
	folder := a.err
	tt.DropFiles(x, y, big)
	tooBig := a.err
	tt.DropFiles(x, y, files...)
	waitFor(t, tt, "the upload", func() bool { return a.notice == nil && strings.Contains(p.term.Text(), "two.txt") })
	p.term.Send([]byte("\r"))

	// then
	// ... both were refused, and the command read the two files where the host put them
	waitFor(t, tt, "cat's output", func() bool { return strings.Contains(p.term.Text(), "<one.txt><two.txt>") })
	screen := p.term.Text()
	if !strings.HasSuffix(folder, "can't be uploaded. Try a selection of regular files.") || !strings.Contains(tooBig, "big.bin") ||
		strings.Contains(screen, "big.bin") || strings.Contains(screen, filepath.Dir(files[0])) || !strings.Contains(screen, "/uploads/") {
		t.Errorf("folder %q, big file %q, screen %q", folder, tooBig, p.term.Text())
	}
}
