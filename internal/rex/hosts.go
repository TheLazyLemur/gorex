//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"gorex/internal/rexlua"
)

// hostRecord is a host of the server's list, as the methods' schemas
// describe it. What the server keeps and gives back is the JSON a client
// put, in raw, fields it does not know included, in the client's order.
type hostRecord struct {
	ID        string   `json:"id,omitempty" jsonschema:"The host's ID, host: and a UUID, chosen by the device that adds it; the server makes one when a put leaves it out."`
	Label     string   `json:"label" jsonschema:"The name the host is reached by, unique in the list ignoring case, of 64 characters at most."`
	Endpoints []string `json:"endpoints" jsonschema:"The addresses that reach the host, in the order to try them, each one rex's -S takes."`
	Icon      string   `json:"icon,omitempty" jsonschema:"An icon's name for clients to show by the label; the server does not read it."`
	HostID    string   `json:"host_id,omitempty" jsonschema:"The host_id the host's server.status gave when it was added, when known."`
	AddedFrom string   `json:"added_from,omitempty" jsonschema:"The device or client that added the host, to show."`
	UpdatedAt string   `json:"updated_at,omitempty" jsonschema:"When the host last changed, RFC 3339; the server sets it."`
	Source    string   `json:"source,omitempty" jsonschema:"Where the configuration file declares the host, as init.lua:12; the server sets it, and a put host has none."`
	raw       json.RawMessage
}

func (h *hostRecord) UnmarshalJSON(b []byte) error {
	type plain hostRecord
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*h = hostRecord(p)
	h.raw = slices.Clone(b)
	return nil
}

func (h hostRecord) MarshalJSON() ([]byte, error) {
	if h.raw != nil {
		return h.raw, nil
	}
	type plain hostRecord
	return json.Marshal(plain(h))
}

type hostsListOut struct {
	Hosts       []hostRecord `json:"hosts" jsonschema:"Every host, sorted by label ignoring case, then by ID; empty when there are none."`
	Hash        string       `json:"hash" jsonschema:"Names this version of the list, as hosts.put, hosts.remove and hosts_changed name it."`
	Diagnostics []diagnostic `json:"diagnostics,omitempty" jsonschema:"What is wrong with the hosts the configuration file declares, when anything is; the hash leaves them out."`
}

type hostsPutIn struct {
	Host hostRecord `json:"host" jsonschema:"The host to add, or to keep in place of the one with its ID."`
	// raw is the host as sent, which hosts.put decodes itself, as Rex's
	// does.
	raw json.RawMessage
}

func (in *hostsPutIn) UnmarshalJSON(b []byte) error {
	var f struct {
		Host json.RawMessage `json:"host"`
	}
	err := json.Unmarshal(b, &f)
	in.raw = f.Host
	return err
}

type hostsPutOut struct {
	Host hostRecord `json:"host" jsonschema:"The host as the server keeps it, with its ID and updated_at."`
	Hash string     `json:"hash" jsonschema:"Names the list after the call, as hosts.list does."`
}

type hostsRemoveIn struct {
	ID string `json:"id" jsonschema:"The host to remove."`
}

type hostsRemoveOut struct {
	Removed bool   `json:"removed" jsonschema:"Whether the host was in the list and is gone now."`
	Hash    string `json:"hash" jsonschema:"Names the list after the call, as hosts.list does."`
}

// NewHostID is a new host's ID, as the device that adds the host
// chooses it.
func NewHostID() string { return newID("host") }

// hostsChanged tells every client that the host list changed.
type hostsChanged struct {
	Hash string `json:"hash"`
}

func hostsMethods() []*method {
	example := hostRecord{ID: "host:0199abcd-1234-7abc-8def-0123456789ab", Label: "studio", Endpoints: []string{"studio.example:7297"}, AddedFrom: "laptop"}
	stored := example
	stored.UpdatedAt = "2026-10-03T12:00:00Z"
	hash := strings.Repeat("9f2c", 16)
	return []*method{
		def("hosts.list", "List the server's hosts: the other servers its clients reach by label.", (*Server).hostsList).readsOnly().
			example(struct{}{}, hostsListOut{Hosts: []hostRecord{stored}, Hash: hash}).
			note("Each device follows one server, its home, for its hosts, so that they all see one list.",
				"The list holds the hosts the configuration file declares with rex.host, each with its source, and those clients put, without one.",
				"A host comes back as it was put, fields the server does not know included; a client that puts it back keeps them.",
				"A declared host with a mistake, or whose label another host has, is left out, and a diagnostic names its line.",
				"A hand edit that broke the file the hosts are kept in fails the call with conflict, naming the file."),
		def("hosts.put", "Add a host to the server's list, or keep it in place of the host with its ID.", (*Server).hostsPut).optional("host").
			example(hostsPutIn{Host: example}, hostsPutOut{Host: stored, Hash: hash}).
			note("The device that adds a host chooses its id, so the same put twice adds one host; without an id the server makes one.",
				"A host the same as the kept one but for updated_at changes nothing, and the result is the kept host.",
				"label is not empty, has no space at either end and is 64 characters at most; another host with the same label, ignoring case, fails the call with conflict.",
				"endpoints has one endpoint at least, each one rex's -S takes; a mistake fails the call with bad_request, naming the field.",
				"A put with a declared host's id keeps it in place of the declaration, as the server never writes the configuration file, and brings back a host hosts.remove removed.",
				"The server sets updated_at, drops source and keeps every other field as sent.",
				"A put that changes the list sends hosts_changed to every connected client.",
				"The file the hosts are kept in holds 1 MiB at most: a put past that fails with too_large."),
		def("hosts.remove", "Remove a host from the server's list.", (*Server).hostsRemove).optional("id").
			example(hostsRemoveIn{ID: example.ID}, hostsRemoveOut{Removed: true, Hash: hash}).
			note("A host not in the list, or no id, removes nothing: removed is false, and no event is sent.",
				"Removing a declared host hides it, as the server never writes the configuration file; removing a put host that took a declared one's place removes both. A later put with the id brings it back.",
				"A removal sends hosts_changed to every connected client.",
				"An id that is not host: and a UUID fails the call with bad_request."),
	}
}

// maxHostsFile is the most the file the hosts are kept in may hold.
const maxHostsFile = 1 << 20

// hostsFile is what the file the hosts are kept in holds, as Rex keeps
// it: the hosts put, as put, and the IDs of declared hosts removed.
type hostsFile struct {
	Version  int               `json:"version"`
	Entries  []json.RawMessage `json:"entries"`
	Removals []hostRemoval     `json:"removals,omitempty"`
}

type hostRemoval struct {
	ID string `json:"id"`
}

func (s *Server) hostsPath() string {
	return filepath.Join(s.opts.StateDir, "overlay", "hosts", "everywhere.json")
}

// readHosts reads the hosts kept: none when there is no file.
func (s *Server) readHosts() (hostsFile, error) {
	f := hostsFile{Version: 1}
	if s.opts.StateDir == "" {
		return f, nil
	}
	b, err := os.ReadFile(s.hostsPath())
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	if err != nil {
		return f, apiErr(CodeConflict, "the hosts file %s cannot be read: %v", s.hostsPath(), err)
	}
	return f, nil
}

// writeHosts keeps f, each host on a line of its own, as Rex writes it.
func (s *Server) writeHosts(f hostsFile) error {
	var b bytes.Buffer
	b.WriteString("{\n  \"version\": 1,\n  \"entries\": [")
	for i, e := range f.Entries {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString("\n    ")
		b.Write(e)
	}
	b.WriteString("\n  ]")
	if len(f.Removals) > 0 {
		b.WriteString(",\n  \"removals\": [")
		for i, r := range f.Removals {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "\n    {\"id\":%q}", r.ID)
		}
		b.WriteString("\n  ]")
	}
	b.WriteString("\n}\n")
	if b.Len() > maxHostsFile {
		return apiErr(CodeTooLarge, "the hosts would take %d bytes, more than the %d the file holds", b.Len(), maxHostsFile)
	}
	if s.opts.StateDir == "" {
		return apiErr(CodeNotSupported, "the server started without a state directory, so it cannot keep hosts")
	}
	p := s.hostsPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// listedHost is a host of the list, and the declaration it comes from,
// when one does.
type listedHost struct {
	id, label, endpoint, declared string
	raw                           json.RawMessage
}

// hostList is the list the hosts kept and those the configuration file
// declares make, sorted, and what is wrong with the declared ones: a
// host kept takes the place of a declared one with its ID, and of one
// with its label.
func (s *Server) hostList(f hostsFile) ([]listedHost, []diagnostic) {
	var out []listedHost
	// A host kept takes the place of the declared one with its ID.
	ids := map[string]bool{}
	for _, e := range f.Entries {
		var h hostRecord
		json.Unmarshal(e, &h)
		out, ids[h.ID] = append(out, listedHost{id: h.ID, label: h.Label, endpoint: first(h.Endpoints), raw: e}), true
	}
	var diags []diagnostic
	for _, d := range s.config.Diagnostics {
		if strings.HasPrefix(d.Message, "rex.host:") {
			diags = append(diags, diagnostic(d))
		}
	}
	// The declarations are checked against each other first, in order,
	// then against the hosts kept, as Rex checks them.
	var declared []listedHost
	for _, h := range s.config.Hosts {
		if ids[h.ID] || slices.ContainsFunc(f.Removals, func(r hostRemoval) bool { return r.ID == h.ID }) {
			continue
		}
		if err := checkHost(h.Label, h.Endpoints); err != nil {
			diags = append(diags, diagnostic{Severity: "warning", Source: h.Source, Message: fmt.Sprintf("host %q is ignored: %v", h.Label, err)})
			continue
		}
		if other := labelUser(declared, h.Label, ""); other != nil {
			diags = append(diags, diagnostic{Severity: "warning", Source: h.Source, Message: "the label " + strconvQuote(other.label) + " is already used by " + other.describe()})
			continue
		}
		raw, _ := json.Marshal(h)
		declared = append(declared, listedHost{id: h.ID, label: h.Label, endpoint: first(h.Endpoints), declared: h.Source, raw: raw})
	}
	kept := len(out)
	for _, h := range declared {
		if other := labelUser(out[:kept], h.label, ""); other != nil {
			diags = append(diags, diagnostic{Severity: "warning", Source: h.declared, Message: "the label " + strconvQuote(other.label) + " is already used by " + other.describe() + ", which was stored through the API"})
			continue
		}
		out = append(out, h)
	}
	slices.SortStableFunc(out, func(a, b listedHost) int {
		if c := strings.Compare(strings.ToLower(a.label), strings.ToLower(b.label)); c != 0 {
			return c
		}
		return strings.Compare(a.id, b.id)
	})
	return out, diags
}

func first(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

func strconvQuote(s string) string { b, _ := json.Marshal(s); return string(b) }

// describe names a host in a message, as Rex does.
func (h *listedHost) describe() string {
	if h.declared != "" {
		return "the host at " + h.endpoint + " declared at " + h.declared
	}
	return "the host at " + h.endpoint
}

// labelUser is the host of the list, but the one with ID id, that has
// label, ignoring case.
func labelUser(list []listedHost, label, id string) *listedHost {
	for i := range list {
		if list[i].id != id && strings.EqualFold(list[i].label, label) {
			return &list[i]
		}
	}
	return nil
}

// hostsHash names a list: the SHA-256 of its hosts as a JSON array.
func hostsHash(list []listedHost) string {
	var b bytes.Buffer
	b.WriteByte('[')
	for i, h := range list {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(h.raw)
	}
	b.WriteByte(']')
	sum := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(sum[:])
}

// checkHost checks a host's label and endpoints, as hosts.put does.
func checkHost(label string, endpoints []string) error {
	switch {
	case label == "":
		return errors.New("host record label: is empty")
	case strings.TrimSpace(label) != label:
		return fmt.Errorf("host record label: %q has leading or trailing space", label)
	case utf8.RuneCountInString(label) > 64:
		return errors.New("host record label: is longer than 64 characters")
	case len(endpoints) == 0:
		return errors.New("host record endpoints: is empty, but a host needs at least one endpoint")
	}
	for i, e := range endpoints {
		if err := CheckEndpoint(e); err != nil {
			return fmt.Errorf("host record endpoints[%d]: %v", i, err)
		}
	}
	return nil
}

// CheckEndpoint checks that an endpoint is one rex's -S takes: a socket
// or pipe, an ssh:// host, or a server's TCP address, as host[:port] or
// an http:// or https:// URL.
func CheckEndpoint(e string) error {
	scheme, _, ok := strings.Cut(e, "://")
	if ok && !slices.Contains([]string{"unix", "npipe", "ssh", "http", "https"}, scheme) {
		return fmt.Errorf("unsupported server endpoint scheme %q", scheme)
	}
	if !ok {
		if _, err := url.Parse("https://" + e); err != nil {
			return fmt.Errorf("parsing server endpoint %q: %v", e, err)
		}
		return nil
	}
	u, err := url.Parse(e)
	if err != nil {
		return fmt.Errorf("parsing server endpoint %q: %v", e, err)
	}
	// /tmp/x is no absolute path on Windows.
	if scheme == "unix" && !filepath.IsAbs(filepath.FromSlash(u.Path)) {
		return fmt.Errorf("Unix server endpoint %q must contain an absolute path", e)
	}
	return nil
}

func (s *Server) hostsList(*ctrl, struct{}) (hostsListOut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.readHosts()
	if err != nil {
		return hostsListOut{}, err
	}
	list, diags := s.hostList(f)
	out := hostsListOut{Hosts: []hostRecord{}, Hash: hostsHash(list), Diagnostics: diags}
	for _, h := range list {
		out.Hosts = append(out.Hosts, hostRecord{raw: h.raw})
	}
	return out, nil
}

func (s *Server) hostsPut(_ *ctrl, in hostsPutIn) (hostsPutOut, error) {
	// Rex reads the host with JSON v2, whose words these are; for a host
	// of the wrong type, v2 says "cannot" or "unable to" at random.
	switch k := jsonKind(in.raw); {
	case in.raw == nil:
		return hostsPutOut{}, apiErr(CodeBadRequest, "host record host: jsontext: unexpected EOF")
	case k == "null":
		return hostsPutOut{}, apiErr(CodeBadRequest, "host record host: EOF")
	case k != "object":
		return hostsPutOut{}, apiErr(CodeBadRequest, "host record host: json: cannot unmarshal JSON %s into Go apitypes.HostRecord", k)
	}
	var h hostRecord
	if err := json.Unmarshal(in.raw, &h); err != nil {
		return hostsPutOut{}, apiErr(CodeBadRequest, "host record host: %v", err)
	}
	if h.ID != "" {
		if err := rexlua.CheckHostID(h.ID); err != nil {
			return hostsPutOut{}, apiErr(CodeBadRequest, "host record id: %v", err)
		}
	}
	if err := checkHost(h.Label, h.Endpoints); err != nil {
		return hostsPutOut{}, apiErr(CodeBadRequest, "%v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.readHosts()
	if err != nil {
		return hostsPutOut{}, err
	}
	before, _ := s.hostList(f)
	fields, err := objectFields(h.raw)
	if err != nil {
		return hostsPutOut{}, apiErr(CodeBadRequest, "host record: %v", err)
	}
	fields = fields.without("source")
	if h.ID == "" {
		h.ID = newID("host")
		fields = fields.with("id", strconvQuote(h.ID))
	}
	if other := labelUser(before, h.Label, h.ID); other != nil {
		return hostsPutOut{}, apiErr(CodeConflict, "the label %s is already used by %s", strconvQuote(other.label), other.describe())
	}
	at := slices.IndexFunc(f.Entries, func(e json.RawMessage) bool {
		var k hostRecord
		json.Unmarshal(e, &k)
		return k.ID == h.ID
	})
	if at >= 0 {
		kept, _ := objectFields(f.Entries[at])
		if kept.without("updated_at").equal(fields.without("updated_at")) {
			return hostsPutOut{Host: hostRecord{raw: f.Entries[at]}, Hash: hostsHash(before)}, nil
		}
	}
	fields = fields.with("updated_at", strconvQuote(time.Now().UTC().Format(time.RFC3339Nano)))
	raw := fields.json()
	if at >= 0 {
		f.Entries[at] = raw
	} else {
		f.Entries = append(f.Entries, raw)
	}
	f.Removals = slices.DeleteFunc(f.Removals, func(r hostRemoval) bool { return r.ID == h.ID })
	if err := s.writeHosts(f); err != nil {
		return hostsPutOut{}, err
	}
	after, _ := s.hostList(f)
	hash := hostsHash(after)
	if hash != hostsHash(before) {
		s.serverEvent("hosts_changed", hostsChanged{hash}, "", "session", "all")
	}
	return hostsPutOut{Host: hostRecord{raw: raw}, Hash: hash}, nil
}

func (s *Server) hostsRemove(_ *ctrl, in hostsRemoveIn) (hostsRemoveOut, error) {
	if in.ID != "" {
		if err := rexlua.CheckHostID(in.ID); err != nil {
			return hostsRemoveOut{}, apiErr(CodeBadRequest, "%v", err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.readHosts()
	if err != nil {
		return hostsRemoveOut{}, err
	}
	before, _ := s.hostList(f)
	if !slices.ContainsFunc(before, func(h listedHost) bool { return h.id == in.ID }) {
		return hostsRemoveOut{Hash: hostsHash(before)}, nil
	}
	f.Entries = slices.DeleteFunc(f.Entries, func(e json.RawMessage) bool {
		var k hostRecord
		json.Unmarshal(e, &k)
		return k.ID == in.ID
	})
	if slices.ContainsFunc(s.config.Hosts, func(d rexlua.DeclaredHost) bool { return d.ID == in.ID }) {
		f.Removals = append(f.Removals, hostRemoval{in.ID})
	}
	if err := s.writeHosts(f); err != nil {
		return hostsRemoveOut{}, err
	}
	after, _ := s.hostList(f)
	hash := hostsHash(after)
	s.serverEvent("hosts_changed", hostsChanged{hash}, "", "session", "all")
	return hostsRemoveOut{Removed: true, Hash: hash}, nil
}

// hostsReloaded tells every client when a load of the configuration
// file changed the host list, which was hash before it; under s.mu.
func (s *Server) hostsReloaded(hash string) {
	f, err := s.readHosts()
	if err != nil {
		return
	}
	list, _ := s.hostList(f)
	if h := hostsHash(list); h != hash {
		s.serverEvent("hosts_changed", hostsChanged{h}, "", "session", "all")
	}
}

// currentHostsHash is the host list's hash, empty when the file is
// broken; under s.mu.
func (s *Server) currentHostsHash() string {
	f, err := s.readHosts()
	if err != nil {
		return ""
	}
	list, _ := s.hostList(f)
	return hostsHash(list)
}

// field is a field of a JSON object, its value in raw, and fields an
// object's, in order.
type field struct {
	key   string
	value json.RawMessage
}

type fields []field

// objectFields reads a JSON object's fields in their order, each value
// compacted.
func objectFields(raw json.RawMessage) (fields, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	var out fields
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, err
		}
		var c bytes.Buffer
		json.Compact(&c, v)
		out = append(out, struct {
			key   string
			value json.RawMessage
		}{t.(string), c.Bytes()})
	}
	return out, nil
}

// with sets key to value, in its place when it has one, else last.
func (fs fields) with(key, value string) fields {
	out := slices.Clone(fs)
	for i := range out {
		if out[i].key == key {
			out[i].value = json.RawMessage(value)
			return out
		}
	}
	return append(out, field{key, json.RawMessage(value)})
}

func (fs fields) without(key string) fields {
	return slices.DeleteFunc(slices.Clone(fs), func(f field) bool {
		return f.key == key
	})
}

// equal reports whether two objects have the same fields and values,
// whatever their order.
func (fs fields) equal(other fields) bool {
	if len(fs) != len(other) {
		return false
	}
	for _, f := range fs {
		i := slices.IndexFunc(other, func(o field) bool {
			return o.key == f.key
		})
		if i < 0 || !bytes.Equal(other[i].value, f.value) {
			return false
		}
	}
	return true
}

// json is the object, compact, its fields in order.
func (fs fields) json() json.RawMessage {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, f := range fs {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(f.key)
		b.Write(k)
		b.WriteByte(':')
		b.Write(f.value)
	}
	b.WriteByte('}')
	return b.Bytes()
}
