package programresume

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

// TestUnderSibling: a path in a sibling of under's directory whose name
// starts with the directory's is not inside it, on Windows too, where a
// relative path starts "..\".
func TestUnderSibling(t *testing.T) {
	// given
	// ... a detect rule that trusts vim with a path under base/b
	base := t.TempDir()
	raw, err := json.Marshal(map[string]any{"command": []any{"vim", map[string]string{"match": "under", "dir": filepath.Join(base, "b")}}, "detect": true})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := ParseRule("vim", raw)
	if err != nil {
		t.Fatal(err)
	}

	launch := func(path string) Launch { return Launch{Args: []string{"vim", path}, Names: []string{"vim"}} }

	// when
	// ... vim runs with a file in base/b, and with one in base/bc
	_, inNamed := Detect([]Rule{rule}, launch(filepath.Join(base, "b", "x")), base, "", false)
	_, siblingNamed := Detect([]Rule{rule}, launch(filepath.Join(base, "bc", "x")), base, "", false)

	// then
	// ... the rule names the first and not the second
	if !inNamed || siblingNamed {
		t.Fatalf("inside named %v, sibling named %v", inNamed, siblingNamed)
	}
}
