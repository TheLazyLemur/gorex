package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// actionTable is phase 0's table of Rex's Mac actions.
const actionTable = "docs/specs/rex-parity/mac-actions.txt"

// tableRow is a line of the table: an action, and the comment that marks
// one GoRex does not have.
type tableRow struct {
	group, name, title, keys, mark string
}

// tableRows reads the table's rows.
func tableRows(t *testing.T) []tableRow {
	t.Helper()
	b, err := os.ReadFile(actionTable)
	if err != nil {
		t.Fatal(err)
	}
	var rows []tableRow
	for _, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		body, mark, _ := strings.Cut(l, "  # ")
		f := strings.Split(body, "\t")
		if len(f) == 3 {
			f = append(f, "")
		}
		if len(f) != 4 {
			t.Fatalf("a row of %d fields: %q", len(f), l)
		}
		rows = append(rows, tableRow{f[0], f[1], f[2], f[3], mark})
	}
	return rows
}

// TestActionTable checks that GoRex's actions are the rows the table does
// not mark, with Rex's titles, groups and default macOS keys, in the
// table's order.
func TestActionTable(t *testing.T) {
	// given
	// ... the table's rows for what GoRex has
	var want []tableRow
	for _, r := range tableRows(t) {
		// That Rex's installed app lacks an action is no mark of GoRex's.
		if r.mark == "" || r.mark == "not in the installed Rex" {
			r.mark = ""
			want = append(want, r)
		}
	}

	// when
	// ... each of GoRex's actions is written as a row, with its bindings' macOS keys
	var got []tableRow
	for _, act := range actions {
		var keys []string
		for _, b := range bindings {
			if b.action == act.name && b.mac != "" {
				keys = append(keys, b.mac)
			}
		}
		got = append(got, tableRow{act.group, act.name, act.title, strings.Join(keys, " "), ""})
	}

	// then
	// ... they are the table's
	if !slices.Equal(got, want) {
		t.Errorf("GoRex's actions and the table differ:\nthe table's: %q\nGoRex's:     %q", want, got)
	}
}

// TestActionTableRex checks the table's names against the Rex app
// installed here, without keeping Rex's own copy: its binary names every
// action of the table but those the table marks as not in it, and the
// settings', which it builds from the settings' keys. A difference is a
// newer Rex's, or a mistake in the table.
func TestActionTableRex(t *testing.T) {
	// given
	// ... the installed Rex app's binary, and the table
	bin, err := os.ReadFile("/Applications/Rex.app/Contents/MacOS/Rex")
	if err != nil {
		t.Skip("no Rex app installed")
	}
	rows := tableRows(t)

	// when
	// ... the names of the table's actions are looked for among the binary's
	// runs of printable characters, as strings(1) finds them
	runs := map[string]bool{}
	for _, run := range strings.FieldsFunc(string(bin), func(r rune) bool { return r < ' ' || r > '~' }) {
		runs[run] = true
	}
	var missing []string
	for _, r := range rows {
		if r.group != "Settings" && r.mark != "not in the installed Rex" && !runs[r.name] {
			missing = append(missing, r.name)
		}
	}

	// then
	// ... each is there
	if len(missing) > 0 {
		t.Errorf("the installed Rex app lacks %q", missing)
	}
}
