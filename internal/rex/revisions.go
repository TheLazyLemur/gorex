package rex

import (
	"encoding/json"
	"fmt"
	"maps"
	"strconv"
	"strings"
)

// apiMinRevision is the oldest API revision the server speaks, as Rex's.
// A connection at an older revision than the newest of revisions gets
// each message in that revision's shapes, by the changes in revisions.
const apiMinRevision = 0

// A revision is what one API revision changed for clients, as Rex's own
// list of revisions has it: what it added, which a connection at an older
// revision cannot call or does not hear; the members it added to existing
// messages, which such a connection neither sends nor sees; and the
// members it renamed.
type revision struct {
	at int
	// added are methods, block methods by their full name, and events.
	added []string
	// blockEvents are the block_event names terminal blocks began to send.
	blockEvents []string
	// hidden lists, by method or event, the JSON pointers of its request
	// or result, or its payload, that the revision added. "-" stands for
	// each item of an array.
	hidden map[string][]string
	// renamed is a member of a method's request and result given a new
	// name.
	renamed *renamed
	// rewritten are the requests the revision changed in code, by method,
	// and how one from an older revision reads now, reporting whether it
	// changed.
	rewritten map[string]func(map[string]any) bool
}

type renamed struct{ method, from, to string }

// revisions are Rex's API revisions after 0, in order. Those to 24 are
// Rex.app 1.0.0's published list; 25 to 31 follow Rex 1.0.1's notes,
// 32 to 38 Rex 1.0.2's, 39 Rex 1.1.0's, and those from 40 Rex 1.1.0-preview.3's.
var revisions = []revision{
	{at: 1, renamed: &renamed{"session.new_split", "/anchor_block_id", "/anchor_id"}},
	{at: 2, hidden: map[string][]string{
		"server.status":     {"/api_revision", "/api_min_revision"},
		"session.bootstrap": {"/server_status/api_revision", "/server_status/api_min_revision"},
	}},
	{at: 3, added: []string{"com.superlogical.terminal.modes"}},
	{at: 4, added: []string{"server.stop"}},
	{at: 5, added: []string{"server.apple.privacy_status"}},
	{at: 6, added: []string{"com.superlogical.terminal.blob_read"}, hidden: map[string][]string{
		"com.superlogical.terminal.format": {"/args/max_bytes", "/id", "/total", "/eof"},
	}},
	{at: 7, added: []string{"com.superlogical.onboarding.set_step", "com.superlogical.onboarding.state"}},
	{at: 8, hidden: map[string][]string{"session.bootstrap": {"/data_tickets"}}},
	{at: 9, added: []string{"session.set_layer_state"}, hidden: map[string][]string{
		"session.attach":    {"/view/windows/-/layers/-/state"},
		"session.bootstrap": {"/attached_sessions/-/view/windows/-/layers/-/state", "/selected_session/view/windows/-/layers/-/state"},
		"session.view":      {"/windows/-/layers/-/state"},
	}},
	{at: 10, hidden: map[string][]string{
		"server.status":            {"/tailscale/control_url"},
		"server.tailscale.disable": {"/tailscale/control_url"},
		"server.tailscale.enable":  {"/control_url", "/tailscale/control_url"},
		"server.tailscale.login":   {"/tailscale/control_url"},
		"server.tailscale.logout":  {"/tailscale/control_url"},
		"server.tailscale.rename":  {"/tailscale/control_url"},
		"session.bootstrap":        {"/server_status/tailscale/control_url"},
		"tailscale_status_changed": {"/control_url"},
	}},
	{at: 11, added: []string{"com.superlogical.terminal.upload_begin"}},
	{at: 12, hidden: map[string][]string{
		"server.status":     {"/listeners"},
		"session.bootstrap": {"/server_status/listeners"},
	}},
	{at: 13, added: []string{"com.superlogical.terminal.download_begin"}},
	{at: 14, added: []string{"com.superlogical.tunnel.info"}},
	{at: 15, added: []string{"com.superlogical.terminal.ports"}},
	{at: 16, blockEvents: []string{"ports_changed"}},
	{at: 17, added: []string{"client_prompt_ended", "client_prompt_requested"}},
	{at: 18, added: []string{"event_dropped"}},
	{at: 19, added: []string{"focus_history.reverse"}},
	{at: 20, added: []string{"client.undo_close"}, hidden: map[string][]string{
		"block.close":          {"/undoable"},
		"session.close_window": {"/undoable"},
		"session.destroy":      {"/undoable"},
	}},
	// 21 also changed when a zoom ends, for every client alike.
	{at: 21, hidden: map[string][]string{
		"session.attach":    {"/view/windows/-/tiled_zoomed_block_id"},
		"session.bootstrap": {"/attached_sessions/-/view/windows/-/tiled_zoomed_block_id", "/selected_session/view/windows/-/tiled_zoomed_block_id"},
		"session.view":      {"/windows/-/tiled_zoomed_block_id"},
	}},
	{at: 22, added: []string{"session.transfer_window"}},
	{at: 23, added: []string{"com.superlogical.fs.download_begin", "com.superlogical.fs.upload_begin"}},
	{at: 24, added: []string{"com.superlogical.terminal.program_resume_records"}, blockEvents: []string{"program_resume_changed"}},
	{at: 25, hidden: map[string][]string{"com.superlogical.terminal.program_resume_records": {"/records/-/reported_command"}}},
	{at: 26, hidden: map[string][]string{
		"session.create":     {"/idempotency_key"},
		"session.new_window": {"/idempotency_key"},
		"session.new_split":  {"/idempotency_key"},
		"session.new_layer":  {"/idempotency_key"},
		"session.new_block":  {"/idempotency_key"},
	}},
	{at: 27, hidden: map[string][]string{"com.superlogical.terminal.program_resume_records": {"/records/-/source"}}},
	{at: 28, hidden: map[string][]string{"com.superlogical.tunnel.info": {"/requested_path"}}},
	{at: 29, hidden: map[string][]string{"com.superlogical.tunnel.info": {"/ssh_agent"}}},
	{at: 30, added: []string{"server.pairing.close", "server.pairing.confirm", "server.pairing.open", "server.pairing.reject", "server.pairing.remove"},
		hidden: map[string][]string{
			"server.status":     {"/pairing"},
			"session.bootstrap": {"/server_status/pairing"},
		}},
	{at: 31, hidden: map[string][]string{"com.superlogical.terminal.program_resume_records": {"/records/-/env"}}},
	{at: 32, hidden: map[string][]string{
		"server.status":            {"/tailscale/outbound"},
		"server.tailscale.disable": {"/tailscale/outbound"},
		"server.tailscale.enable":  {"/outbound", "/tailscale/outbound"},
		"server.tailscale.login":   {"/tailscale/outbound"},
		"server.tailscale.logout":  {"/tailscale/outbound"},
		"server.tailscale.rename":  {"/tailscale/outbound"},
		"session.bootstrap":        {"/server_status/tailscale/outbound"},
		"tailscale_status_changed": {"/outbound"},
	}},
	{at: 33, rewritten: map[string]func(map[string]any) bool{
		"block.close":          undoableForSecs,
		"session.close_window": undoableForSecs,
		"session.destroy":      undoableForSecs,
	}},
	// 34 added only GET /api/pairing/dial, an HTTP route.
	{at: 35, added: []string{"com.superlogical.terminal.input"}},
	{at: 36, hidden: map[string][]string{
		"block_closed":           {"/creator_name", "/flavor", "/label", "/reason"},
		"block_created":          {"/creator_name", "/flavor", "/label"},
		"session.describe_block": {"/block/layer_id"},
		"session.list_blocks":    {"/blocks/-/layer_id"},
		"target.complete":        {"/completions/-/target/layer_id"},
		"target.resolve":         {"/results/-/target/layer_id", "/results/-/candidates/-/layer_id"},
	}},
	{at: 37, hidden: map[string][]string{"com.superlogical.terminal.format": {"/args/area"}}},
	{at: 38, hidden: map[string][]string{"com.superlogical.terminal.program_resume_records": {"/records/-/program_path"}}},
	// 39 also lists the device_policy feature in the welcome, which Rex
	// sends at every revision.
	{at: 39, hidden: map[string][]string{
		"server.status":     {"/device_policy"},
		"session.bootstrap": {"/server_status/device_policy"},
	}},
	// 40 added the com.superlogical.audio creator, and 41 changed its
	// speaker's stream to 48 kHz stereo; Rex offers both at every
	// revision.
	// 42 also made a call to an unavailable block fail with
	// block_unavailable, where an older connection gets conflict.
	{at: 42, added: []string{"block_availability_changed"}, hidden: blockMember("availability", nil)},
	{at: 43, added: []string{"block_creators_changed"}, hidden: map[string][]string{
		"block_creator.list": {"/generation", "/creators/-/plugin", "/creators/-/availability"},
	}},
	{at: 44, added: []string{"plugins_changed", "server.plugin_restart"}, hidden: map[string][]string{
		"server.status":     {"/plugins", "/plugins_generation"},
		"session.bootstrap": {"/server_status/plugins", "/server_status/plugins_generation"},
	}},
	// 45 also added a layout's host, which Rex takes at every revision.
	{at: 45, hidden: map[string][]string{"session.new_block": {"/host"}}},
	// 46 also added a request's forwarded_for, which Rex takes at every
	// revision, and issued_tickets, of 55 and 56, comes with it at every one.
	{at: 46, hidden: map[string][]string{"data.connect": {"/channel_nonce"}}},
	{at: 47, hidden: blockMember("ui", map[string][]string{
		"block_created":      {"/ui"},
		"block_creator.list": {"/creators/-/flavors/-/ui"},
	})},
	{at: 48, hidden: blockMember("host", map[string][]string{
		"block_created": {"/host"},
		"block_closed":  {"/host"},
	})},
}

// blockMember is the pointers of a member a revision added to each block
// of a view and a block list, with more.
func blockMember(name string, more map[string][]string) map[string][]string {
	m := map[string][]string{
		"session.attach":         {"/view/windows/-/layers/-/blocks/-/" + name},
		"session.bootstrap":      {"/attached_sessions/-/view/windows/-/layers/-/blocks/-/" + name, "/selected_session/view/windows/-/layers/-/blocks/-/" + name},
		"session.view":           {"/windows/-/layers/-/blocks/-/" + name},
		"session.list_blocks":    {"/blocks/-/" + name},
		"session.describe_block": {"/block/" + name},
	}
	maps.Copy(m, more)
	return m
}

// newest is the newest revision of the table: a connection at an older
// one gets its messages in that revision's shapes.
var newest = revisions[len(revisions)-1].at

// since is the revision each added name came with; blockSince each block
// event's.
var since, blockSince = func() (map[string]int, map[string]int) {
	m, b := map[string]int{}, map[string]int{}
	for _, r := range revisions {
		for _, n := range r.added {
			m[n] = r.at
		}
		for _, n := range r.blockEvents {
			b[n] = r.at
		}
	}
	return m, b
}()

// revisionNumber is a hello's revision: what is not a whole number from 0
// to 2^32-1 counts as 0, as with Rex.
type revisionNumber int

func (n *revisionNumber) UnmarshalJSON(b []byte) error {
	v, err := strconv.ParseUint(string(b), 10, 32)
	if err != nil {
		v = 0
	}
	*n = revisionNumber(v)
	return nil
}

// negotiate picks a hello's revision as Rex does: the client's newest, or
// the server's when that is older. It returns the reason to close with
// when the client's oldest is newer than the server's newest.
func negotiate(h hello) (int, string) {
	if int(h.APIMinRevision) > apiRevision {
		return 0, fmt.Sprintf("no common API revision: server speaks %d to %d, client needs %d to %d; update the server",
			apiMinRevision, apiRevision, h.APIMinRevision, h.APIRevision)
	}
	return min(int(h.APIRevision), apiRevision), ""
}

// compatName is the name revisions know a request by: a block method
// called through block.method goes by its full name, once its block is
// found.
func (s *Server) compatName(method string, payload json.RawMessage) string {
	var in blockMethodIn
	if method != "block.method" || json.Unmarshal(payload, &in) != nil {
		return method
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.blocks[in.BlockID]; b != nil {
		return b.creator.name + "." + in.Method
	}
	return method
}

// tooLow is the error for a request, of method and known to revisions as
// name, that a connection's revision does not have.
func tooLow(method, name string, rev int) error {
	if n := since[name]; n > rev {
		return apiErr(CodeRevisionTooLow, "method %q needs API revision %d, but this connection uses revision %d (the server supports %d to %d)",
			method, n, rev, apiMinRevision, apiRevision)
	}
	return nil
}

// upgrade turns a request sent at revision rev into the current shapes:
// renamed members take their new names and members rev does not have go.
func upgrade(method string, payload json.RawMessage, rev int) (json.RawMessage, error) {
	var v any
	changed := false
	for _, r := range revisions {
		if r.at <= rev || (r.hidden[method] == nil && r.rewritten[method] == nil && (r.renamed == nil || r.renamed.method != method)) {
			continue
		}
		if v == nil && json.Unmarshal(payload, &v) != nil {
			return payload, nil // the method refuses it as it is
		}
		if rn := r.renamed; rn != nil && rn.method == method {
			moved, err := rename(v, rn.from, rn.to)
			if err != nil {
				return nil, apiErr(CodeBadRequest, "compat: change at revision %d (%s: renamed %s to %s): %v", r.at, method, rn.from, rn.to, err)
			}
			changed = changed || moved
		}
		for _, p := range r.hidden[method] {
			changed = hide(v, p) || changed
		}
		if m, ok := v.(map[string]any); ok && r.rewritten[method] != nil {
			changed = r.rewritten[method](m) || changed
		}
	}
	if !changed {
		return payload, nil
	}
	return json.Marshal(v)
}

// undoableForSecs reads a close's request from a connection below
// revision 33 as Rex does: undoable goes, and undoable true, with no
// undoable_for_secs, becomes 60 seconds.
func undoableForSecs(m map[string]any) bool {
	u, ok := m["undoable"]
	if !ok {
		return false
	}
	delete(m, "undoable")
	if _, set := m["undoable_for_secs"]; u == true && !set {
		m["undoable_for_secs"] = 60
	}
	return true
}

// downgrade turns a result or an event's payload of name into revision
// rev's shapes, undoing the newer revisions from the newest.
func downgrade(name string, payload json.RawMessage, rev int) json.RawMessage {
	var v any
	changed := false
	for i := len(revisions) - 1; i >= 0 && revisions[i].at > rev; i-- {
		r := revisions[i]
		rn := r.renamed
		if r.hidden[name] == nil && (rn == nil || rn.method != name) {
			continue
		}
		if v == nil && json.Unmarshal(payload, &v) != nil {
			return payload
		}
		for _, p := range r.hidden[name] {
			changed = hide(v, p) || changed
		}
		if rn != nil && rn.method == name {
			moved, _ := rename(v, rn.to, rn.from)
			changed = changed || moved
		}
	}
	if !changed {
		return payload // as it was written, member order and all
	}
	b, _ := json.Marshal(v)
	return b
}

// downgradeEvent is an event in revision rev's shapes, or false when rev
// does not have it.
func downgradeEvent(e Event, rev int) (Event, bool) {
	if since[e.Type] > rev {
		return e, false
	}
	if e.Type != "session_event" {
		e.Payload = downgrade(e.Type, e.Payload, rev)
		return e, true
	}
	var se SessionEvent
	if json.Unmarshal(e.Payload, &se) != nil {
		return e, true
	}
	if since[se.Event.Type] > rev {
		return e, false
	}
	if p := downgrade(se.Event.Type, se.Event.Payload, rev); string(p) != string(se.Event.Payload) {
		se.Event.Payload = p
		e.Payload, _ = json.Marshal(se)
	}
	if se.Event.Type == "block_event" {
		var be struct {
			Name string `json:"name"`
		}
		json.Unmarshal(se.Event.Payload, &be)
		return e, blockSince[be.Name] <= rev
	}
	return e, true
}

// pointer splits a JSON pointer of revisions into its members.
func pointer(p string) []string { return strings.Split(strings.TrimPrefix(p, "/"), "/") }

// hide removes the member at p from v, reporting whether there was one.
func hide(v any, p string) bool {
	found := false
	walk(v, pointer(p), func(m map[string]any, k string) {
		_, ok := m[k]
		found = found || ok
		delete(m, k)
	})
	return found
}

// rename moves each member at from to the name to's last part gives,
// reporting whether there was one, and failing as Rex does when an object
// has both.
func rename(v any, from, to string) (bool, error) {
	name := pointer(to)
	newName := name[len(name)-1]
	moved := false
	var err error
	walk(v, pointer(from), func(m map[string]any, k string) {
		x, ok := m[k]
		if !ok {
			return
		}
		if _, both := m[newName]; both {
			err = fmt.Errorf("jsonchange: cannot rename %s to %q: the object already has that member", from, newName)
			return
		}
		delete(m, k)
		m[newName] = x
		moved = true
	})
	return moved, err
}

// walk calls at for the object that holds the last member of path and
// that member's name, "-" in path going through each item of an array.
func walk(v any, path []string, at func(map[string]any, string)) {
	switch x := v.(type) {
	case map[string]any:
		if len(path) == 1 {
			at(x, path[0])
			return
		}
		walk(x[path[0]], path[1:], at)
	case []any:
		if path[0] != "-" {
			return
		}
		for _, item := range x {
			walk(item, path[1:], at)
		}
	}
}
