//go:build darwin || freebsd || linux || windows

package rex

import (
	"archive/tar"
	"bufio"
	"context"
	"encoding/base32"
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
	"sync"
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
	methods: sync.OnceValue(func() map[string]*blockMethod {
		return map[string]*blockMethod{
			"download_begin": bdef("download_begin", "Find files and directories to send to the client as a tar, and issue a ticket for the rex.data.bytes.v1 data connection that carries it. The block sends the tar and ends its output; the connection closes normally once all of it is sent.", (*Server).fsDownload),
			"upload_begin":   bdef("upload_begin", "Get ready to take files and directories from the client as a tar, and issue a ticket for the rex.data.bytes.v1 data connection that carries it. The client sends the tar and ends its input; the connection closes normally once every file is in place.", (*Server).fsUpload),
		}
	}),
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

// Counts are how many top-level entries a copy's tar holds, how many
// entries in all, and how many bytes of file content.
type Counts struct {
	Roots   int64 `json:"roots"`
	Entries int64 `json:"entries"`
	Size    int64 `json:"size"`
}

// RuleError is a copy that breaks one of rex cp's rules, as a directory
// without recursion does, rather than one that failed.
type RuleError string

func (e RuleError) Error() string { return string(e) }

// copyErr is a copy's failure as the fs block answers it.
func copyErr(err error) error {
	var rule RuleError
	if !errors.As(err, &rule) && errors.Is(err, fs.ErrNotExist) {
		return apiErr(CodeNotFound, "not found: %v", err)
	}
	return apiErr(CodeBadRequest, "%v", err)
}

// collectTree finds what a copy of roots, absolute paths each named in
// errors as shown names it, sends: each a top-level entry named by the
// last element of its path, a symbolic link followed, and a directory,
// with recursion, with all it holds, links in it kept as links and
// devices, FIFOs and sockets in it skipped.
func collectTree(roots, shown []string, recursive bool) ([]fsEntry, Counts, error) {
	var entries []fsEntry
	n := Counts{Roots: int64(len(roots))}
	named := map[string]string{}
	for i, root := range roots {
		st, err := os.Stat(root)
		switch {
		case err != nil:
			return nil, n, err
		case st.IsDir() && !recursive:
			return nil, n, RuleError(shown[i] + ": is a directory; copying one needs recursion")
		case !st.IsDir() && !st.Mode().IsRegular():
			return nil, n, RuleError(shown[i] + ": is not a file or a directory, so it cannot be copied")
		}
		name := filepath.Base(root)
		if other, ok := named[name]; ok {
			return nil, n, RuleError(fmt.Sprintf("%s: has the same name as %s, so one would replace the other", shown[i], other))
		}
		named[name] = shown[i]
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
			if !fi.IsDir() && !fi.Mode().IsRegular() && fi.Mode()&fs.ModeSymlink == 0 {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			entries = append(entries, fsEntry{name: name + "/" + filepath.ToSlash(rel), path: p, info: fi})
			return nil
		})
		if err != nil {
			return nil, n, err
		}
	}
	for _, e := range entries {
		if e.info.Mode().IsRegular() {
			n.Size += e.info.Size()
		}
	}
	n.Entries = int64(len(entries))
	return entries, n, nil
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
	entries, n, err := collectTree(roots, roots, in.Recursive)
	if err != nil {
		return fsDownloadOut{}, copyErr(err)
	}
	out := fsDownloadOut{Roots: n.Roots, Entries: n.Entries, Size: n.Size}
	t := s.bytesTicket(c, b, in.Ref, func(ctx context.Context, ws *websocket.Conn) {
		if err := sendTar(ctx, ws, entries, func(Counts) {}); err != nil {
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

// progressReader reads r, telling progress of each read.
type progressReader struct {
	r    io.Reader
	n    *Counts
	tell func(Counts)
}

func (p progressReader) Read(b []byte) (int, error) {
	k, err := p.r.Read(b)
	if k > 0 {
		p.n.Size += int64(k)
		p.tell(*p.n)
	}
	return k, err
}

// sendTar sends a tar of entries, then the empty message that ends it,
// telling progress of what went. Ownership is left out, as Rex leaves it.
func sendTar(ctx context.Context, ws *websocket.Conn, entries []fsEntry, progress func(Counts)) error {
	bw := bufio.NewWriterSize(tarOut{ctx, ws}, maxDataMessage)
	tw := tar.NewWriter(bw)
	var done Counts
	buf := make([]byte, maxDataMessage)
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
		if h.Typeflag == tar.TypeReg {
			f, err := os.Open(e.path)
			if err != nil {
				return err
			}
			_, err = io.CopyBuffer(tw, progressReader{f, &done, progress}, buf)
			f.Close()
			if err != nil {
				return err
			}
		}
		done.Entries++
		progress(done)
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
	into, rename, err := copyDest(dest, mustBeDir(in.Path), in.Roots)
	if err != nil {
		return fsUploadOut{}, copyErr(err)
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
		ws.SetReadLimit(maxDataMessage)
		err := func() error {
			stage, err := newStaging(into)
			if err != nil {
				return err
			}
			defer s.recordStaging(stage)()
			return receiveTar(&tarIn{ctx: ctx, ws: ws}, stage, into, rename, Counts{in.Roots, in.Entries, in.Size}, func(Counts) {})
		}()
		if err != nil {
			log.Printf("rex: upload %s to block %s: %v", in.Ref, b.id, err)
			ws.Close(uploadBroken, "data stream broke a rule")
			return
		}
		ws.Close(websocket.StatusNormalClosure, "")
	})
	return fsUploadOut{Ticket: t.Ticket, ExpiresInMS: t.ExpiresInMS, Path: dest}, nil
}

// mustBeDir reports whether a copy's destination ends with a separator,
// which says it must be a directory.
func mustBeDir(dest string) bool {
	return strings.HasSuffix(dest, "/") || strings.HasSuffix(dest, string(filepath.Separator))
}

// copyDest is where a copy of roots top-level entries to dest, a clean
// absolute path, puts them: into, a directory, each under its own name,
// or, when rename is not empty, the one entry there under that name.
func copyDest(dest string, mustBeDir bool, roots int64) (into, rename string, err error) {
	st, err := os.Stat(dest)
	switch {
	case err == nil && st.IsDir():
		return dest, "", nil
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return "", "", err
	case mustBeDir:
		return "", "", RuleError(dest + ": is not a directory")
	case roots > 1:
		return "", "", RuleError(fmt.Sprintf("%s: is not a directory, and %d sources cannot share one name", dest, roots))
	}
	into = filepath.Dir(dest)
	if st, err := os.Stat(into); err != nil {
		return "", "", err
	} else if !st.IsDir() {
		return "", "", RuleError(fmt.Sprintf("%s: is inside %s, which is not a directory", dest, into))
	}
	return into, filepath.Base(dest), nil
}

// stagingPrefix starts the name of a staging directory, which a copy
// fills beside its destination before moving what it holds in place.
const stagingPrefix = ".rex-fs-"

// newStaging makes a staging directory in into, named as Rex names its.
func newStaging(into string) (string, error) {
	p := filepath.Join(into, stagingPrefix+base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(newToken()))
	return p, os.Mkdir(p, 0o700)
}

// stagingRecords keeps, while an upload fills a staging directory, a
// file in the state directory naming it, so that the next server removes
// what a crash left: fs-staging/<pid>-<instance>/<name>, holding its path,
// with .locks/<pid>-<instance> locked while the server runs.
type stagingRecords struct {
	once sync.Once
	dir  string   // empty when they cannot be kept
	lock *os.File // held, never closed
}

// recordStaging records stage until the returned func is called.
func (s *Server) recordStaging(stage string) func() {
	r := &s.staging
	r.once.Do(func() {
		root, name := filepath.Join(s.opts.StateDir, "fs-staging"), s.stateName()
		err := os.MkdirAll(filepath.Join(root, ".locks"), 0o700)
		if err == nil {
			r.lock, err = os.OpenFile(filepath.Join(root, ".locks", name), os.O_CREATE|os.O_RDWR, 0o600)
		}
		if err == nil {
			err = LockFile(r.lock)
		}
		if err == nil {
			err = os.Mkdir(filepath.Join(root, name), 0o700)
		}
		if err != nil {
			log.Printf("rex: the fs block will not record staging directories: %v", err)
			return
		}
		r.dir = filepath.Join(root, name)
	})
	if r.dir == "" {
		return func() {}
	}
	p := filepath.Join(r.dir, filepath.Base(stage))
	if err := os.WriteFile(p, []byte(stage), 0o600); err != nil {
		log.Printf("rex: recording an fs staging directory: %v", err)
		return func() {}
	}
	return func() { os.Remove(p) }
}

// staleRecords names the record directories of servers, by pid and
// instance.
var staleRecords = regexp.MustCompile(`^[0-9]+-[0-9a-f]{16}$`)

// sweepStaging removes the staging directories that servers which ended
// before their uploads did recorded in stateDir, and the records, but
// those of a server that still runs, whose lock is held.
func sweepStaging(stateDir string) {
	root := filepath.Join(stateDir, "fs-staging")
	dirs, _ := os.ReadDir(root)
	for _, d := range dirs {
		if d.IsDir() && staleRecords.MatchString(d.Name()) {
			sweepRecords(root, d.Name())
		}
	}
}

// sweepRecords removes what the server name recorded in root, unless it
// still runs. A record names a directory only by its absolute path and
// its own name, a staging directory's.
func sweepRecords(root, name string) {
	lockPath := filepath.Join(root, ".locks", name)
	if f, err := os.OpenFile(lockPath, os.O_RDWR, 0); err == nil {
		if LockFile(f) != nil {
			f.Close()
			return
		}
		defer func() {
			f.Close()
			os.Remove(lockPath)
		}()
	}
	dir := filepath.Join(root, name)
	records, _ := os.ReadDir(dir)
	for _, r := range records {
		b, err := os.ReadFile(filepath.Join(dir, r.Name()))
		p := string(b)
		if err != nil || !strings.HasPrefix(r.Name(), stagingPrefix) || !filepath.IsAbs(p) || filepath.Base(p) != r.Name() {
			continue
		}
		if err := os.RemoveAll(p); err != nil {
			log.Printf("rex: removing a stale fs staging directory: %v", err)
		}
	}
	os.RemoveAll(dir)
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

// receiveTar takes a tar of want from r into stage, a staging directory
// in into, then moves it in place, so that a copy that fails changes
// nothing, and removes stage. It tells progress of what came.
func receiveTar(r io.Reader, stage, into, rename string, want Counts, progress func(Counts)) error {
	defer os.RemoveAll(stage)
	tr := tar.NewReader(r)
	var roots []string
	var dirs []stagedDir
	isDir := map[string]bool{}
	var done Counts
	var seen int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(h.Name, "/")
		if seen++; seen > want.Entries {
			return fmt.Errorf("the tar has more than the %d entries announced", want.Entries)
		}
		if name == "" || path.Clean(name) != name || path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("%q is not a relative path", h.Name)
		}
		if parent := path.Dir(name); parent == "." {
			if roots = append(roots, name); int64(len(roots)) > want.Roots {
				return fmt.Errorf("the tar has more than the %d top-level entries announced", want.Roots)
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
			if h.Size > want.Size-done.Size {
				return fmt.Errorf("the tar has more than the %d bytes announced", want.Size)
			}
			if err := writeStaged(p, progressReader{tr, &done, progress}, h); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s is neither a file, a directory nor a symbolic link", name)
		}
		done.Entries++
		progress(done)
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
		return fmt.Errorf("%s: is not a directory, and the copy has a directory of that name", to)
	}
	*moves = append(*moves, [2]string{from, to})
	return nil
}

// stateName names what this server keeps in a directory of the state
// directory shared with other servers: its pid and the start of its
// instance's ID, as Rex names its.
func (s *Server) stateName() string {
	return fmt.Sprintf("%d-%s", os.Getpid(), strings.ReplaceAll(s.instance, "-", "")[:16])
}

// Tree is what a copy from this machine sends.
type Tree struct {
	entries []fsEntry
	Counts
}

// CollectTree finds what a copy of paths, each a file or, with
// recursion, a directory of this machine, sends, as an fs block finds
// what it sends: a failure that breaks a rule is a RuleError, naming the
// path as given.
func CollectTree(paths []string, recursive bool) (*Tree, error) {
	roots := make([]string, len(paths))
	for i, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		roots[i] = abs
	}
	entries, n, err := collectTree(roots, paths, recursive)
	return &Tree{entries, n}, err
}

// errCopyRefused is an upload the fs block refused, in Rex's words.
var errCopyRefused = errors.New("the server refused the upload: a file would have replaced a directory or a directory a file, or the server could not create one of the entries (the server's log says which); nothing was changed")

// BeginUpload asks an fs block for a ticket to send t to dest, a path of
// its machine.
func (c *Client) BeginUpload(ctx context.Context, session, block, dest string, t *Tree) (string, error) {
	var out fsUploadOut
	in := fsUploadIn{Ref: "upload:" + newUUID(), Path: dest, Roots: t.Roots, Entries: t.Entries, Size: t.Size}
	err := c.CallContext(ctx, FSCreator+".upload_begin", map[string]any{"session_id": session, "block_id": block, "args": in}, &out)
	return out.Ticket, err
}

// SendTree sends t with an upload's ticket, telling progress of what
// went, until the block has put all of it in place.
func (c *Client) SendTree(ctx context.Context, ticket string, t *Tree, progress func(Counts)) error {
	ws, err := c.openTicket(ticket)
	if err != nil {
		return err
	}
	defer ws.CloseNow()
	// The block's close comes while the tar still goes when it refuses it.
	closed := make(chan error, 1)
	go func() {
		for {
			if _, _, err := ws.Read(ctx); err != nil {
				closed <- err
				return
			}
		}
	}()
	sent := sendTar(ctx, ws, t.entries, progress)
	err = <-closed
	switch websocket.CloseStatus(err) {
	case websocket.StatusNormalClosure:
		return sent
	case uploadBroken:
		return errCopyRefused
	}
	if sent != nil {
		return sent
	}
	return err
}

// Download is what an fs block's download_begin said it sends.
type Download struct {
	Ticket string `json:"ticket"`
	Counts
}

// BeginDownload asks an fs block for a ticket for the tar of paths of its
// machine, patterns among them.
func (c *Client) BeginDownload(ctx context.Context, session, block string, paths []string, recursive bool) (Download, error) {
	var out Download
	in := fsDownloadIn{Ref: "download:" + newUUID(), Paths: paths, Recursive: recursive}
	err := c.CallContext(ctx, FSCreator+".download_begin", map[string]any{"session_id": session, "block_id": block, "args": in}, &out)
	return out, err
}

// ReceiveTree takes a download to dest, a path of this machine, as an
// fs block takes an upload, telling progress of what came: a failure
// that breaks a rule is a RuleError.
func (c *Client) ReceiveTree(ctx context.Context, d Download, dest string, progress func(Counts)) error {
	abs, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	into, rename, err := copyDest(abs, mustBeDir(dest), d.Roots)
	if err != nil {
		return err
	}
	ws, err := c.openTicket(d.Ticket)
	if err != nil {
		return err
	}
	defer ws.CloseNow()
	// Nothing goes the other way.
	if err := ws.Write(ctx, websocket.MessageBinary, nil); err != nil {
		return err
	}
	stage, err := newStaging(into)
	if err != nil {
		return err
	}
	if err := receiveTar(&tarIn{ctx: ctx, ws: ws}, stage, into, rename, d.Counts, progress); err != nil {
		return err
	}
	if _, _, err := ws.Read(ctx); websocket.CloseStatus(err) != websocket.StatusNormalClosure {
		return err
	}
	return nil
}
