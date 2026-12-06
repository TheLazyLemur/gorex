//go:build darwin || freebsd || linux || windows

package rex

import (
	"archive/tar"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/coder/websocket"
)

// An fs block copies files and directories between its machine and a
// client, as Rex's com.superlogical.fs does, for rex cp: download_begin
// and upload_begin each issue a ticket for a rex.data.bytes.v1 data
// connection that carries a tar, an empty message ending each direction.

const (
	FSCreator = "com.superlogical.fs"
	FSFlavor  = FSCreator + ".fs"
)

type fsOptions struct {
	WorkingDir string `json:"working_dir,omitempty" jsonschema:"The directory relative paths are read from: absolute, or starting with ~ for the home directory, and existing. It does not confine the block. The home directory when left out."`
}

var fsCreator = &blockCreator{
	name: FSCreator, title: "Files", description: "Copies files and directories between this machine and a client, for rex cp.",
	flavors: []flavor{{Name: "fs", Flavor: FSFlavor, Title: "Filesystem", OptionsSchema: schemaOf[fsOptions](),
		Description: "Reads and writes files on the machine the server runs on."}},
	methods: map[string]*blockMethod{
		"download_begin": bdef("download_begin", "Find files and directories to send to the client as a tar, and issue a ticket for the rex.data.bytes.v1 data connection that carries it. The block sends the tar and ends its output; the connection closes normally once all of it is sent.", (*Server).fsDownload),
		"upload_begin":   bdef("upload_begin", "Get ready to take files and directories from the client as a tar, and issue a ticket for the rex.data.bytes.v1 data connection that carries it. The client sends the tar and ends its input; the connection closes normally once every file is in place.", (*Server).fsUpload),
	},
}

// startFS starts an fs block with its options.
func (s *Server) startFS(id string, raw json.RawMessage) (*block, error) {
	// Named as Rex's, which a type error's message names.
	type Options fsOptions
	var o Options
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, apiErr(CodeBadRequest, "creating %q: decoding flavor options: %v", FSFlavor, err)
		}
	}
	dir := o.WorkingDir
	if dir == "" {
		dir = "~"
	}
	if !strings.HasPrefix(dir, "~") && !filepath.IsAbs(dir) {
		return nil, apiErr(CodeBadRequest, "creating %q: working_dir: %q is not an absolute path and does not start with ~", FSFlavor, dir)
	}
	dir, err := homePath(dir)
	if err != nil {
		return nil, apiErr(CodeInternal, "%v", err)
	}
	if st, err := os.Stat(dir); err != nil {
		return nil, apiErr(CodeBadRequest, "creating %q: working_dir: %v", FSFlavor, err)
	} else if !st.IsDir() {
		return nil, apiErr(CodeBadRequest, "creating %q: working_dir: %s is not a directory", FSFlavor, dir)
	}
	return &block{id: id, created: time.Now(), creator: fsCreator, flavor: FSFlavor, rules: &s.rules, fsDir: dir,
		streams: map[*stream]struct{}{}, done: make(chan struct{}), ended: make(chan struct{}), wake: make(chan struct{}, 1)}, nil
}

// homePath is a path with a leading ~ read as the home directory.
func homePath(p string) (string, error) {
	rest, ok := strings.CutPrefix(p, "~")
	if !ok {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, rest), nil
}

// fsPath resolves a path of a request: absolute, from the home directory
// for one starting ~, or from the block's working directory.
func (b *block) fsPath(p string) (string, error) {
	p, err := homePath(p)
	if err != nil {
		return "", apiErr(CodeInternal, "%v", err)
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(b.fsDir, p)
	}
	return filepath.Clean(p), nil
}

// canonicalUUID is a UUID as Rex wants one in a ref.
var canonicalUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// checkRef checks a ref is kind: and a UUID in canonical form.
func checkRef(ref, kind string) error {
	id, ok := strings.CutPrefix(ref, kind+":")
	switch {
	case !ok:
		return apiErr(CodeBadRequest, "ref %q does not start with %q", ref, kind+":")
	case !canonicalUUID.MatchString(id):
		return apiErr(CodeBadRequest, "ref %q does not end with a UUID in canonical form", ref)
	}
	return nil
}

type fsDownloadIn struct {
	Ref       string   `json:"ref" jsonschema:"The reference of the download's stream: download: and a UUID of the client's choosing, in canonical form."`
	Paths     []string `json:"paths" jsonschema:"The files and directories to send: absolute, from the home directory for one starting ~, or from the block's working directory, each perhaps a pattern of *, ? and [...] as Go's filepath.Match reads them. One that matches nothing fails the request. Each match is a top-level entry of the tar, named by the last element of its path."`
	Recursive bool     `json:"recursive,omitempty" jsonschema:"Send directories with all they hold; without it, a directory among the matches fails the request."`
}

type fsDownloadOut struct {
	Ticket      string `json:"ticket" jsonschema:"A ticket, good once, for the HELLO of the data connection that carries the tar."`
	ExpiresInMS uint32 `json:"expires_in_ms" jsonschema:"How long the ticket is good for, in milliseconds; a download whose connection has not come by then is dropped."`
	Roots       int64  `json:"roots" jsonschema:"How many top-level entries the tar holds."`
	Entries     int64  `json:"entries" jsonschema:"How many files, directories and symbolic links the tar holds in all."`
	Size        int64  `json:"size" jsonschema:"How many bytes of file content the tar holds."`
}

// fsEntry is a file, directory or symbolic link a tar holds, by its
// name in the tar.
type fsEntry struct {
	name, path string
	info       fs.FileInfo
}

// fsDownload finds what a client asked for and issues a ticket for the
// tar of it.
func (s *Server) fsDownload(c *ctrl, b *block, in fsDownloadIn) (fsDownloadOut, error) {
	if err := checkRef(in.Ref, "download"); err != nil {
		return fsDownloadOut{}, err
	}
	if len(in.Paths) == 0 {
		return fsDownloadOut{}, apiErr(CodeBadRequest, "paths is empty")
	}
	var roots []string
	for _, p := range in.Paths {
		p, err := b.fsPath(p)
		if err != nil {
			return fsDownloadOut{}, err
		}
		if !strings.ContainsAny(p, `*?[`) {
			roots = append(roots, p)
			continue
		}
		matches, err := filepath.Glob(p)
		switch {
		case err != nil:
			return fsDownloadOut{}, apiErr(CodeBadRequest, "%s: %v", p, err)
		case len(matches) == 0:
			return fsDownloadOut{}, apiErr(CodeNotFound, "not found: %s matches nothing", p)
		}
		roots = append(roots, matches...)
	}
	var entries []fsEntry
	out := fsDownloadOut{Roots: int64(len(roots))}
	named := map[string]string{}
	for _, root := range roots {
		// A source that is a symbolic link is followed.
		st, err := os.Stat(root)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return fsDownloadOut{}, apiErr(CodeNotFound, "not found: %v", err)
		case err != nil:
			return fsDownloadOut{}, apiErr(CodeBadRequest, "%v", err)
		case st.IsDir() && !in.Recursive:
			return fsDownloadOut{}, apiErr(CodeBadRequest, "%s: is a directory; copying one needs recursion", root)
		case !st.IsDir() && !st.Mode().IsRegular():
			return fsDownloadOut{}, apiErr(CodeBadRequest, "%s: is not a file or a directory, so it cannot be copied", root)
		}
		name := filepath.Base(root)
		if other, ok := named[name]; ok {
			return fsDownloadOut{}, apiErr(CodeBadRequest, "%s: has the same name as %s, so one would replace the other", root, other)
		}
		named[name] = root
		entries = append(entries, fsEntry{name: name, path: root, info: st})
		if !st.IsDir() {
			continue
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || p == root {
				return err
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			// Devices, FIFOs and sockets inside a directory are skipped.
			if !fi.IsDir() && !fi.Mode().IsRegular() && fi.Mode()&fs.ModeSymlink == 0 {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			entries = append(entries, fsEntry{name: name + "/" + filepath.ToSlash(rel), path: p, info: fi})
			return nil
		})
		if err != nil {
			return fsDownloadOut{}, apiErr(CodeBadRequest, "%v", err)
		}
	}
	for _, e := range entries {
		if e.info.Mode().IsRegular() {
			out.Size += e.info.Size()
		}
	}
	out.Entries = int64(len(entries))
	t := s.bytesTicket(c, b, in.Ref, func(ctx context.Context, ws *websocket.Conn) {
		if err := sendTar(ctx, ws, entries); err != nil {
			log.Printf("rex: download %s from block %s: %v", in.Ref, b.id, err)
			ws.Close(websocket.StatusInternalError, "data provider failed")
			return
		}
		ws.Close(websocket.StatusNormalClosure, "")
	})
	out.Ticket, out.ExpiresInMS = t.Ticket, t.ExpiresInMS
	return out, nil
}

// tarOut writes to a data connection, a binary message a write.
type tarOut struct {
	ctx context.Context
	ws  *websocket.Conn
}

func (w tarOut) Write(p []byte) (int, error) {
	if err := w.ws.Write(w.ctx, websocket.MessageBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// sendTar sends a tar of entries, then the empty message that ends it.
// Ownership is left out, as Rex leaves it.
func sendTar(ctx context.Context, ws *websocket.Conn, entries []fsEntry) error {
	bw := bufio.NewWriterSize(tarOut{ctx, ws}, maxDataMessage)
	tw := tar.NewWriter(bw)
	for _, e := range entries {
		fi := e.info
		h := &tar.Header{Name: e.name, Mode: int64(fi.Mode().Perm()), ModTime: fi.ModTime(), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		switch {
		case fi.IsDir():
			h.Name, h.Typeflag = h.Name+"/", tar.TypeDir
		case fi.Mode()&fs.ModeSymlink != 0:
			link, err := os.Readlink(e.path)
			if err != nil {
				return err
			}
			h.Typeflag, h.Linkname = tar.TypeSymlink, link
		default:
			h.Size = fi.Size()
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		f, err := os.Open(e.path)
		if err != nil {
			return err
		}
		_, err = io.Copy(tw, f)
		f.Close()
		if err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	return ws.Write(ctx, websocket.MessageBinary, nil)
}

type fsUploadIn struct {
	Ref     string `json:"ref" jsonschema:"The reference of the upload's stream: upload: and a UUID of the client's choosing, in canonical form."`
	Path    string `json:"path,omitempty" jsonschema:"Where the files go. An existing directory takes each top-level entry of the tar; otherwise the directory to hold it must exist, the tar must have one top-level entry, and that entry takes this name, replacing a file there. A trailing separator says it must be a directory. Absolute, from the home directory for one starting ~, or from the block's working directory, which empty means."`
	Roots   int64  `json:"roots" jsonschema:"How many top-level entries the tar holds; at least 1."`
	Entries int64  `json:"entries" jsonschema:"How many files, directories and symbolic links the tar holds in all, the top-level entries among them."`
	Size    int64  `json:"size" jsonschema:"How many bytes of file content the tar holds; the upload is refused when the destination's disk lacks the room."`
}

type fsUploadOut struct {
	Ticket      string `json:"ticket" jsonschema:"A ticket, good once, for the HELLO of the data connection that carries the tar."`
	ExpiresInMS uint32 `json:"expires_in_ms" jsonschema:"How long the ticket is good for, in milliseconds; an upload whose connection has not come by then is dropped."`
	Path        string `json:"path" jsonschema:"The destination's absolute path, to show people."`
}

// fsUpload checks where a client's files are to go and issues a ticket
// for the tar of them.
func (s *Server) fsUpload(c *ctrl, b *block, in fsUploadIn) (fsUploadOut, error) {
	if err := checkRef(in.Ref, "upload"); err != nil {
		return fsUploadOut{}, err
	}
	if in.Roots < 1 || in.Entries < in.Roots || in.Size < 0 {
		return fsUploadOut{}, apiErr(CodeBadRequest, "roots %d, entries %d and size %d do not describe a tar with something in it", in.Roots, in.Entries, in.Size)
	}
	dest, err := b.fsPath(in.Path)
	if err != nil {
		return fsUploadOut{}, err
	}
	mustBeDir := strings.HasSuffix(in.Path, "/") || strings.HasSuffix(in.Path, string(filepath.Separator))
	// into is the directory the entries go in; rename, when not empty, the
	// name the one top-level entry takes there.
	into, rename := dest, ""
	if st, err := os.Stat(dest); err != nil || !st.IsDir() {
		switch {
		case mustBeDir:
			return fsUploadOut{}, apiErr(CodeBadRequest, "%s: is not a directory", dest)
		case in.Roots > 1:
			return fsUploadOut{}, apiErr(CodeBadRequest, "%s: is not a directory, and %d sources cannot share one name", dest, in.Roots)
		}
		into, rename = filepath.Dir(dest), filepath.Base(dest)
		st, err := os.Stat(into)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return fsUploadOut{}, apiErr(CodeNotFound, "not found: %v", err)
		case err != nil:
			return fsUploadOut{}, apiErr(CodeBadRequest, "%v", err)
		case !st.IsDir():
			return fsUploadOut{}, apiErr(CodeBadRequest, "%s: is inside %s, which is not a directory", dest, into)
		}
	}
	free, err := freeBytes(into)
	if err != nil {
		return fsUploadOut{}, apiErr(CodeInternal, "the free space of %s: %v", into, err)
	}
	if free-in.Size < MinUploadFree {
		return fsUploadOut{}, apiErr(CodeTooLarge, "too large: the upload needs %d bytes and must leave %d free, but %s has %d free", in.Size, MinUploadFree, into, free)
	}
	t := s.bytesTicket(c, b, in.Ref, func(ctx context.Context, ws *websocket.Conn) {
		// Nothing comes the other way.
		ws.Write(ctx, websocket.MessageBinary, nil)
		if err := receiveTar(ctx, ws, into, rename, in); err != nil {
			log.Printf("rex: upload %s to block %s: %v", in.Ref, b.id, err)
			ws.Close(uploadBroken, "data stream broke a rule")
			return
		}
		ws.Close(websocket.StatusNormalClosure, "")
	})
	return fsUploadOut{Ticket: t.Ticket, ExpiresInMS: t.ExpiresInMS, Path: dest}, nil
}

// tarIn reads a data connection's binary messages as one stream,
// which the empty message ends.
type tarIn struct {
	ctx  context.Context
	ws   *websocket.Conn
	buf  []byte
	done bool
}

func (r *tarIn) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		if r.done {
			return 0, io.EOF
		}
		_, m, err := r.ws.Read(r.ctx)
		if err != nil {
			return 0, err
		}
		r.done, r.buf = len(m) == 0, m
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

// stagedDir is a directory the tar made, whose permissions and time are
// set once all it holds is in place.
type stagedDir struct {
	path string
	perm fs.FileMode
	mod  time.Time
}

// receiveTar takes a tar into a staging directory beside its destination,
// then moves it in place, so that a copy that fails changes nothing.
func receiveTar(ctx context.Context, ws *websocket.Conn, into, rename string, in fsUploadIn) error {
	ws.SetReadLimit(maxDataMessage)
	r := &tarIn{ctx: ctx, ws: ws}
	// shortcut: a staging directory a crash leaves behind stays, where Rex records them to clean up; record them if crashes leave litter.
	stage, err := os.MkdirTemp(into, ".rex-cp-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	tr := tar.NewReader(r)
	var roots []string
	var dirs []stagedDir
	isDir := map[string]bool{}
	var entries, size int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(h.Name, "/")
		if entries++; entries > in.Entries {
			return fmt.Errorf("the tar has more than the %d entries announced", in.Entries)
		}
		if name == "" || path.Clean(name) != name || path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("%q is not a relative path", h.Name)
		}
		if parent := path.Dir(name); parent == "." {
			if roots = append(roots, name); int64(len(roots)) > in.Roots {
				return fmt.Errorf("the tar has more than the %d top-level entries announced", in.Roots)
			}
		} else if !isDir[parent] {
			return fmt.Errorf("%s is inside %s, which is not a directory of the tar", name, parent)
		}
		if _, ok := isDir[name]; ok {
			return fmt.Errorf("%s comes twice", name)
		}
		p := filepath.Join(stage, filepath.FromSlash(name))
		isDir[name] = h.Typeflag == tar.TypeDir
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.Mkdir(p, 0o700); err != nil {
				return err
			}
			dirs = append(dirs, stagedDir{p, fs.FileMode(h.Mode).Perm(), h.ModTime})
		case tar.TypeSymlink:
			if err := os.Symlink(h.Linkname, p); err != nil {
				return err
			}
		case tar.TypeReg:
			if size += h.Size; size > in.Size {
				return fmt.Errorf("the tar has more than the %d bytes announced", in.Size)
			}
			if err := writeStaged(p, tr, h); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s is neither a file, a directory nor a symbolic link", name)
		}
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		return err
	}
	switch {
	case len(roots) == 0:
		return errors.New("the tar is empty")
	case rename != "" && len(roots) != 1:
		return fmt.Errorf("the tar has %d top-level entries, which cannot share one name", len(roots))
	}
	// Directories get their permissions and times once all they hold is
	// in, deepest first.
	for _, d := range slices.Backward(dirs) {
		if err := os.Chmod(d.path, d.perm); err != nil {
			return err
		}
		if err := os.Chtimes(d.path, d.mod, d.mod); err != nil {
			return err
		}
	}
	var moves [][2]string
	for _, root := range roots {
		to := filepath.Join(into, root)
		if rename != "" {
			to = filepath.Join(into, rename)
		}
		if err := plan(filepath.Join(stage, root), to, &moves); err != nil {
			return err
		}
	}
	for _, m := range moves {
		if err := os.Rename(m[0], m[1]); err != nil {
			return err
		}
	}
	return nil
}

// writeStaged writes a regular file of the tar, with its permissions and
// modification time.
func writeStaged(p string, r io.Reader, h *tar.Header) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if err == nil {
		err = f.Close()
	} else {
		f.Close()
	}
	if err == nil {
		err = os.Chmod(p, fs.FileMode(h.Mode).Perm())
	}
	if err == nil {
		err = os.Chtimes(p, h.ModTime, h.ModTime)
	}
	return err
}

// plan lists the renames that put a staged entry at to: the whole entry
// where nothing is, or what a staged directory holds, merged into the
// directory there; a file where a directory is, or the reverse, fails it.
func plan(from, to string, moves *[][2]string) error {
	there, err := os.Lstat(to)
	if errors.Is(err, fs.ErrNotExist) {
		*moves = append(*moves, [2]string{from, to})
		return nil
	}
	if err != nil {
		return err
	}
	staged, err := os.Lstat(from)
	if err != nil {
		return err
	}
	switch {
	case staged.IsDir() && there.IsDir():
		names, err := os.ReadDir(from)
		if err != nil {
			return err
		}
		for _, n := range names {
			if err := plan(filepath.Join(from, n.Name()), filepath.Join(to, n.Name()), moves); err != nil {
				return err
			}
		}
		return nil
	case there.IsDir():
		return fmt.Errorf("%s: is a directory, and the copy has a file of that name", to)
	case staged.IsDir():
		return fmt.Errorf("%s: is a file, and the copy has a directory of that name", to)
	}
	*moves = append(*moves, [2]string{from, to})
	return nil
}
