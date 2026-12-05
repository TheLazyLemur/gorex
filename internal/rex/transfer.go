//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/coder/websocket"
	"go.mitchellh.com/libghostty"
)

// A terminal moves files between its machine and a client's as Rex's
// does: download_begin and upload_begin each issue a ticket for a data
// connection of rex.data.bytes.v1, whose binary messages carry a file's
// bytes, an empty one ending them. The data connection runs a pipe the
// block keeps for the ticket's reference.

// pipe carries a byte stream over a data connection, once its WELCOME
// is sent, and closes it.
type pipe func(ctx context.Context, ws *websocket.Conn)

// MaxUpload is the largest file a terminal takes, as Rex's.
const MaxUpload = 100 << 20

// MinUploadFree is the space, in bytes, a terminal's uploads leave free
// on the disk that holds them, with what the terminal has reserved for
// uploads yet to arrive counted as used, as Rex's.
const MinUploadFree = 2 << 30

// uploadBroken is the status an upload whose bytes break its size closes
// with, as Rex's.
const uploadBroken websocket.StatusCode = 4006

// addPipe keeps a pipe for a reference until a data connection takes it
// or its ticket expires.
func (b *block) addPipe(ref string, p pipe) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pipes == nil {
		b.pipes = map[string]pipe{}
	}
	b.pipes[ref] = p
	time.AfterFunc(ticketLife, func() {
		b.mu.Lock()
		if _, unused := b.pipes[ref]; unused {
			delete(b.pipes, ref)
			delete(b.reserved, ref)
		}
		b.mu.Unlock()
	})
}

// takePipe returns the pipe for a reference, or nil when the block has
// none; b.mu is held.
func (b *block) takePipe(ref string) pipe {
	if p := b.pipes[ref]; p != nil {
		delete(b.pipes, ref)
		return p
	}
	if b.tun != nil {
		return b.tun.pipe(ref)
	}
	return nil
}

// sessionHolding is the session a block is in; s.mu is held.
func (s *Server) sessionHolding(id string) string {
	for _, rs := range s.rsessions {
		if rs.hasBlock(id) {
			return rs.model.ID
		}
	}
	return ""
}

// bytesTicket issues a ticket for a data connection to a block's pipe.
func (s *Server) bytesTicket(c *ctrl, b *block, ref string, p pipe) dataConnectOut {
	b.addPipe(ref, p)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issueTicket(c, s.sessionHolding(b.id), b.id, ref, bytesProtocol)
}

type downloadIn struct {
	Ref         string `json:"ref" jsonschema:"The reference of the file's stream: download: and a new UUID, in lower case, of the client's choosing."`
	Path        string `json:"path" jsonschema:"The file: a relative path is from the working directory of the terminal's foreground process, and ~ at the start is the home directory. Percent escapes are left as they are."`
	IfNoneMatch string `json:"if_none_match,omitempty" jsonschema:"The version of the copy the client has, from an earlier result for the path: when the file still has it, the result says not_modified and has no ticket."`
}

type downloadOut struct {
	Ticket      string `json:"ticket,omitempty" jsonschema:"A ticket, good once, for the HELLO of the data connection that carries the file, from the same user only; left out with not_modified."`
	ExpiresInMS uint32 `json:"expires_in_ms,omitempty" jsonschema:"How long the ticket is good for, in milliseconds; left out with not_modified."`
	NotModified bool   `json:"not_modified,omitempty" jsonschema:"The file still has the version if_none_match named: the client's copy is current, and there is nothing to download."`
	Path        string `json:"path" jsonschema:"The file's absolute path, its symlinks left as they are."`
	Name        string `json:"name" jsonschema:"The file's name, the last element of path."`
	Size        int64  `json:"size" jsonschema:"The file's size in bytes when it was looked at, to show progress by: the stream carries what the file holds as it is read."`
	ModifiedAt  string `json:"modified_at" jsonschema:"When the file was last changed, as an RFC 3339 time, which programs can set to anything: version tells whether it changed."`
	Version     string `json:"version,omitempty" jsonschema:"A string that changes whenever the file's contents may have, for caching; left out when the file changed in the last second, and then the download must not be cached."`
}

// terminalDownload opens a file of the terminal's machine for a client
// to download.
func (s *Server) terminalDownload(c *ctrl, b *block, in downloadIn) (downloadOut, error) {
	if !strings.HasPrefix(in.Ref, "download:") {
		return downloadOut{}, apiErr(CodeBadRequest, "ref %q does not start with %q", in.Ref, "download:")
	}
	path, err := b.pathOf(in.Path)
	if err != nil {
		return downloadOut{}, err
	}
	st, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return downloadOut{}, apiErr(CodeNotFound, "%s does not exist", path)
	case err != nil:
		return downloadOut{}, apiErr(CodeBadRequest, "%v", err)
	case st.IsDir():
		return downloadOut{}, apiErr(CodeBadRequest, "not a regular file: %s is a directory", path)
	case !st.Mode().IsRegular():
		return downloadOut{}, apiErr(CodeBadRequest, "not a regular file: %s", path)
	}
	out := downloadOut{Path: path, Name: filepath.Base(path), Size: st.Size(), ModifiedAt: st.ModTime().Format(time.RFC3339Nano)}
	// A file changed within the last second may change again within the
	// same tick of its clock: it has no version, as in Rex. Its status
	// change time is the one a program cannot set back.
	if changed := ctimeOf(st); time.Since(changed) > time.Second {
		out.Version = fmt.Sprintf("%x-%x-%x", st.ModTime().UnixNano(), changed.UnixNano(), st.Size())
	}
	if out.Version != "" && in.IfNoneMatch == out.Version {
		out.NotModified = true
		return out, nil
	}
	t := s.bytesTicket(c, b, in.Ref, func(ctx context.Context, ws *websocket.Conn) {
		f, err := os.Open(path)
		if err != nil {
			ws.Close(websocket.StatusInternalError, "data provider failed")
			return
		}
		defer f.Close()
		buf := make([]byte, maxDataMessage)
		for {
			n, err := f.Read(buf)
			if n > 0 && ws.Write(ctx, websocket.MessageBinary, buf[:n]) != nil {
				return
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				ws.Close(websocket.StatusInternalError, "data provider failed")
				return
			}
		}
		ws.Write(ctx, websocket.MessageBinary, nil)
		ws.Close(websocket.StatusNormalClosure, "")
	})
	out.Ticket, out.ExpiresInMS = t.Ticket, t.ExpiresInMS
	return out, nil
}

// pathOf resolves a path as a program in the terminal would: from the
// foreground process's working directory, ~ the home directory.
func (b *block) pathOf(path string) (string, error) {
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", apiErr(CodeInternal, "%v", err)
		}
		return filepath.Join(home, path[1:]), nil
	}
	if filepath.IsAbs(path) {
		return path, nil
	}
	dir, _, _ := b.dir()
	if dir == "" {
		return "", apiErr(CodeNotFound, "the terminal's working directory is not known")
	}
	return filepath.Join(dir, path), nil
}

type uploadIn struct {
	Ref   string `json:"ref" jsonschema:"The reference of the file's stream: upload: and a new UUID, in lower case, of the client's choosing."`
	Name  string `json:"name" jsonschema:"The file's name: its last path element is used, without control characters."`
	Size  int64  `json:"size" jsonschema:"The file's exact size in bytes."`
	Batch string `json:"batch,omitempty" jsonschema:"An ID of the client's choosing for files whose paths are typed together; left out, the file goes on its own."`
	Index int    `json:"index,omitempty" jsonschema:"The file's place in its batch, from 0: the paths are typed in this order."`
	Count int    `json:"count,omitempty" jsonschema:"How many files the batch holds; required with batch."`
}

type uploadOut struct {
	Ticket      string `json:"ticket" jsonschema:"A ticket, good once, for the HELLO of the data connection that carries the file, from the same user only."`
	ExpiresInMS uint32 `json:"expires_in_ms" jsonschema:"How long the ticket is good for, in milliseconds."`
}

// uploadBatch is the paths of a batch's files, by index, those that
// arrived set.
type uploadBatch struct {
	paths []string
	left  int
}

// terminalUpload reserves a place on the terminal's machine for a file a
// client sends, whose path the terminal types once its batch arrived.
func (s *Server) terminalUpload(c *ctrl, b *block, in uploadIn) (uploadOut, error) {
	switch {
	case !strings.HasPrefix(in.Ref, "upload:"):
		return uploadOut{}, apiErr(CodeBadRequest, "ref %q does not start with %q", in.Ref, "upload:")
	case in.Size < 0:
		return uploadOut{}, apiErr(CodeBadRequest, "size %d is negative", in.Size)
	case in.Size > MaxUpload:
		return uploadOut{}, apiErr(CodeTooLarge, "the file is %d bytes, more than the %d a terminal accepts", in.Size, MaxUpload)
	case in.Batch == "":
		in.Index, in.Count = 0, 1
	case in.Index < 0 || in.Index >= in.Count:
		return uploadOut{}, apiErr(CodeBadRequest, "index %d is not within a batch of %d files", in.Index, in.Count)
	}
	name := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, filepath.Base(strings.ReplaceAll(in.Name, `\`, "/")))
	if name == "" || name == "." || name == "/" || name == ".." {
		// shortcut: Rex takes an empty name too, and what it names the file then is unprobed; GoRex calls it upload.
		name = "upload"
	}
	dest := filepath.Join(s.opts.StateDir, "uploads", fmt.Sprintf("%d-%s", os.Getpid(), strings.ReplaceAll(s.instance, "-", "")[:16]), strings.TrimPrefix(b.id, "block:"),
		strings.TrimPrefix(in.Ref, "upload:"), name)
	if err := os.MkdirAll(s.opts.StateDir, 0o700); err != nil {
		return uploadOut{}, apiErr(CodeInternal, "%v", err)
	}
	free, err := freeBytes(s.opts.StateDir)
	if err != nil {
		return uploadOut{}, apiErr(CodeInternal, "the free space of %s: %v", s.opts.StateDir, err)
	}
	b.mu.Lock()
	used := in.Size
	for _, n := range b.reserved {
		used += n
	}
	if free-used < MinUploadFree {
		b.mu.Unlock()
		return uploadOut{}, apiErr(CodeConflict, "the disk uploads go to has %d bytes free, and with this terminal's uploads they must leave %d", free, MinUploadFree)
	}
	batch := b.uploads[in.Batch]
	switch {
	case in.Batch == "":
		batch = &uploadBatch{paths: make([]string, 1), left: 1}
	case batch == nil:
		batch = &uploadBatch{paths: make([]string, in.Count), left: in.Count}
		if b.uploads == nil {
			b.uploads = map[string]*uploadBatch{}
		}
		b.uploads[in.Batch] = batch
	case len(batch.paths) != in.Count:
		b.mu.Unlock()
		return uploadOut{}, apiErr(CodeBadRequest, "batch %s has %d files, not %d", in.Batch, len(batch.paths), in.Count)
	}
	if b.reserved == nil {
		b.reserved = map[string]int64{}
	}
	b.reserved[in.Ref] = in.Size
	b.mu.Unlock()
	t := s.bytesTicket(c, b, in.Ref, func(ctx context.Context, ws *websocket.Conn) {
		err := receive(ctx, ws, dest, in.Size)
		b.mu.Lock()
		delete(b.reserved, in.Ref)
		b.mu.Unlock()
		if err != nil {
			os.Remove(dest)
			log.Printf("rex: upload %s to block %s: %v", in.Ref, b.id, err)
			ws.Close(uploadBroken, "data stream broke a rule")
			return
		}
		b.arrived(in.Batch, batch, in.Index, dest)
		ws.Close(websocket.StatusNormalClosure, "")
	})
	return uploadOut{Ticket: t.Ticket, ExpiresInMS: t.ExpiresInMS}, nil
}

// receive writes what a data connection carries to a new file at dest,
// until the empty message that ends it, which must come after size bytes.
func receive(ctx context.Context, ws *websocket.Conn, dest string, size int64) error {
	ws.SetReadLimit(maxDataMessage)
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	var n int64
	for {
		_, msg, err := ws.Read(ctx)
		switch {
		case err != nil:
			return err
		case len(msg) == 0 && n != size:
			return fmt.Errorf("the upload ended after %d bytes of %d", n, size)
		case len(msg) == 0:
			return f.Close()
		}
		if n += int64(len(msg)); n > size {
			return fmt.Errorf("the upload is longer than its %d bytes", size)
		}
		if _, err := f.Write(msg); err != nil {
			return err
		}
	}
}

// arrived notes a file of a batch arrived at path, and types the batch's
// paths once they all have, as if pasted.
func (b *block) arrived(id string, batch *uploadBatch, index int, path string) {
	b.mu.Lock()
	batch.paths[index] = path
	batch.left--
	if batch.left > 0 {
		b.mu.Unlock()
		return
	}
	delete(b.uploads, id)
	var text strings.Builder
	for _, p := range batch.paths {
		text.WriteString(ShellQuoted(p) + " ")
	}
	var typed []byte
	if !b.closed {
		bracketed, _ := b.vt.Mode(libghostty.ModeBracketedPaste)
		typed, _ = libghostty.PasteEncode([]byte(text.String()), bracketed)
	}
	b.mu.Unlock()
	b.input(typed)
}

// shellSafe are the characters a shell takes as they are in a word.
var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_./,:@%+=-]$`)

// ShellQuoted is a path as a shell word, each other character after a
// backslash, as Rex types it.
func ShellQuoted(p string) string {
	var out strings.Builder
	for _, r := range p {
		if !shellSafe.MatchString(string(r)) && r < 0x80 {
			out.WriteByte('\\')
		}
		out.WriteRune(r)
	}
	return out.String()
}
