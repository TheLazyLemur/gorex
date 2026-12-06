package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/egoist/mygo"

	"gorex/internal/rex"
)

// Files reach a terminal as Rex's do: dropped on a pane, pasted or
// chosen with Insert File…, they are typed as shell-escaped paths, as a
// paste. On a remote host they upload first, through the terminal's
// upload_begin, and the host types the paths where they landed. A pasted
// image is written to a file first.

// pastedDir holds the files pasted images are written to, Rex's
// rex-dropped-files in the temporary folder; tests set their own.
var pastedDir = filepath.Join(os.TempDir(), "rex-dropped-files")

// chooseFiles asks for files to insert, as Insert File… does; tests set
// their own.
var chooseFiles = func(parent *mygo.Window) ([]string, error) {
	return mygo.Dialog.Open(mygo.OpenDialogOptions{Parent: parent, Title: "Insert File", ButtonLabel: "Insert", Multiple: true})
}

// pasteFiles pastes the clipboard's files into p, else its image when
// it holds no text, and reports whether it did.
func (a *App) pasteFiles(p *Pane) bool {
	if files := a.services.ReadClipboardFiles(); len(files) > 0 {
		a.sendFiles(p, files)
		return true
	}
	if a.services.ReadClipboard() != "" {
		return false
	}
	png := a.services.ReadClipboardImage()
	if png == nil {
		return false
	}
	f, err := savePasted(png)
	if err != nil {
		a.err = "Couldn't paste the image: " + err.Error()
		return true
	}
	a.sendFiles(p, []string{f})
	return true
}

// savePasted writes a pasted image to a new file of pastedDir.
// shortcut: the files stay until the system clears its temporary folder,
// Rex's rule for removing them being unpublished.
func savePasted(png []byte) (string, error) {
	if err := os.MkdirAll(pastedDir, 0o700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(pastedDir, "")
	if err != nil {
		return "", err
	}
	f := filepath.Join(dir, "image.png")
	return f, os.WriteFile(f, png, 0o600)
}

// insertFile asks for files and types their paths in the focused pane,
// as Insert File… does.
func (a *App) insertFile() {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	p := t.Focus
	go func() {
		files, err := chooseFiles(a.win)
		a.update(func() {
			switch {
			case err != nil:
				a.err = "Couldn't insert files: " + err.Error()
			case len(files) > 0:
				a.sendFiles(p, files)
			}
		})
	}()
}

// sendFiles types the paths of files in p, as a paste, after uploading
// them when p's host is another machine.
func (a *App) sendFiles(p *Pane, files []string) {
	if p == nil || p.term == nil || len(files) == 0 {
		return
	}
	if a.remote != nil {
		a.upload(p, files)
		return
	}
	var typed strings.Builder
	for _, f := range files {
		typed.WriteString(typedFile(f) + " ")
	}
	p.term.Paste(typed.String())
}

// typedFile is a file's path as this system's shells read it: escaped
// with backslashes, as Rex types it, but on Windows, whose paths are
// made of them, and whose cmd.exe and PowerShell both take a path in
// double quotes, which no file's name there holds.
func typedFile(f string) string {
	if runtime.GOOS != "windows" {
		return rex.ShellQuoted(f)
	}
	if strings.ContainsFunc(f, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(`\:._-`, r)
	}) {
		return `"` + f + `"`
	}
	return f
}

// upload sends files to p's host, which types their paths once all
// arrived, showing the progress in a notice. Only regular files of up to
// rex.MaxUpload bytes go, and nothing goes when one of them cannot.
func (a *App) upload(p *Pane, files []string) {
	var total int64
	for _, f := range files {
		st, err := os.Stat(f)
		switch {
		case err != nil || !st.Mode().IsRegular():
			a.err = filepath.Base(f) + " can't be uploaded. Try a selection of regular files."
			return
		case st.Size() > rex.MaxUpload:
			a.err = fmt.Sprintf("Couldn't upload %s: it is larger than the %d MB a terminal takes.", filepath.Base(f), rex.MaxUpload>>20)
			return
		}
		total += st.Size()
	}
	what := filepath.Base(files[0])
	if len(files) > 1 {
		what = fmt.Sprintf("%d files", len(files))
	}
	a.say("Uploading "+what, progress(0, total))
	shown := a.notice
	c, session, block := a.client, a.session, p.Block
	go func() {
		var last time.Time
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		err := c.Upload(ctx, session, block, files, func(n int64) {
			if time.Since(last) < 200*time.Millisecond && n < total {
				return
			}
			last = time.Now()
			a.update(func() {
				if a.notice == shown {
					shown.body, shown.until = progress(n, total), time.Now().Add(noticeFor)
				}
			})
		})
		a.update(func() {
			if a.notice == shown {
				a.notice = nil
			}
			if err != nil {
				a.err = "Couldn't upload " + what + ": " + err.Error()
			}
		})
	}()
}

// progress is how much of an upload went, in megabytes.
func progress(n, total int64) string {
	return fmt.Sprintf("%.1f of %.1f MB", float64(n)/1e6, float64(total)/1e6)
}
