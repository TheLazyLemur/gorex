//go:build !windows

package devicepolicy

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// The expected outputs are Rex 1.0.2-preview.2's, run as root in a
// Linux container with each policy at /etc/rex/device-policy.jsonc,
// that path written <path> and its directory <dir>; its version, there
// 1.0.2-preview.2, is held to here as this program's.
const rexVersion = "1.0.2-preview.2"

// policyAt is the policy of a file store at path that the test's own
// account owns, as root owns the real one.
func policyAt(path string) *Policy {
	return read([]store{fileStore{path: path, owner: uint32(os.Getuid())}}, rexVersion)
}

// textOf is the policy's text with path written <path> and its
// directory <dir>.
func textOf(p *Policy, path string) string {
	var b bytes.Buffer
	p.WriteText(&b)
	return strings.ReplaceAll(strings.ReplaceAll(b.String(), path, "<path>"), filepath.Dir(path), "<dir>")
}

// policyFile writes text as a policy file of mode 0644 in a directory of
// mode 0755, and gives its path.
func policyFile(t *testing.T, text string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "rex")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "device-policy.jsonc")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPolicyLikeRex(t *testing.T) {
	untrusted := func(why string) string {
		r := "the device policy at <path> cannot be trusted: " + why
		return "policy: managed\nremote access: locked: " + r + "\ntailscale: locked: " + r + "\nanonymous listeners: locked: " + r + "\npairing: locked: " + r + "\nwebsocket origins: none: " + r + "\nstore: file <path>: untrusted: " + why + "\n"
	}
	const allowed = "remote access: allowed\ntailscale: allowed\nanonymous listeners: allowed\npairing: allowed\n"
	newer := " (the policy may be written for a different version of Rex)"
	for _, c := range []struct{ policy, want string }{
		{`{"version": 1}`, "policy: managed\n" + allowed + "websocket origins: any\nstore: file <path>: valid\n"},
		{"{\"version\": 1, // c\n \"allow_tailscale\": false,}", "policy: managed\nremote access: allowed\ntailscale: locked: allow_tailscale is false in the device policy at <path>\nanonymous listeners: allowed\npairing: allowed\nwebsocket origins: any\nstore: file <path>: valid\n"},
		{`{"version": 1, "allow_anonymous": false}`, "policy: managed\nremote access: allowed\ntailscale: allowed\nanonymous listeners: locked: allow_anonymous is false in the device policy at <path>\npairing: allowed\nwebsocket origins: any\nstore: file <path>: valid\n"},
		{`{"version": 1, "allow_pairing": false}`, "policy: managed\nremote access: allowed\ntailscale: allowed\nanonymous listeners: allowed\npairing: locked: allow_pairing is false in the device policy at <path>\nwebsocket origins: any\nstore: file <path>: valid\n"},
		{`{"version": 1, "allow_remote_access": false}`, "policy: managed\nremote access: locked: allow_remote_access is false in the device policy at <path>\ntailscale: locked: allow_remote_access is false in the device policy at <path>\nanonymous listeners: locked: allow_remote_access is false in the device policy at <path>\npairing: locked: allow_remote_access is false in the device policy at <path>\nwebsocket origins: any\nstore: file <path>: valid\n"},
		{`{"version": 1, "allow_remote_access": false, "allow_tailscale": false}`, "policy: managed\nremote access: locked: allow_remote_access is false in the device policy at <path>\ntailscale: locked: allow_tailscale is false in the device policy at <path>\nanonymous listeners: locked: allow_remote_access is false in the device policy at <path>\npairing: locked: allow_remote_access is false in the device policy at <path>\nwebsocket origins: any\nstore: file <path>: valid\n"},
		{`{"version": 1, "allow_tailscale": true, "allow_anonymous": true, "allow_remote_access": true, "allow_pairing": true}`, "policy: managed\n" + allowed + "websocket origins: any\nstore: file <path>: valid\n"},
		{`{"version": 1, "bogus": 1, "Allow_Tailscale": false}`, "policy: managed\n" + allowed + "websocket origins: any\nstore: file <path>: valid\nwarning: the device policy at <path> has the key \"bogus\", which this version of Rex does not know and ignores (the policy may be written for a newer Rex)\nwarning: the device policy at <path> has the key \"Allow_Tailscale\", which this version of Rex does not know and ignores (the policy may be written for a newer Rex)\n"},
		{`{"version": 1, "minimum_version": "9.0.0"}`, "policy: managed\nminimum version: 9.0.0 (this is 1.0.2-preview.2)\nremote access: locked: the device policy at <path> requires Rex 9.0.0 or newer, but this is Rex 1.0.2-preview.2 (upgrade Rex to turn these features on)\ntailscale: locked: the device policy at <path> requires Rex 9.0.0 or newer, but this is Rex 1.0.2-preview.2 (upgrade Rex to turn these features on)\nanonymous listeners: locked: the device policy at <path> requires Rex 9.0.0 or newer, but this is Rex 1.0.2-preview.2 (upgrade Rex to turn these features on)\npairing: locked: the device policy at <path> requires Rex 9.0.0 or newer, but this is Rex 1.0.2-preview.2 (upgrade Rex to turn these features on)\nwebsocket origins: none: the device policy at <path> requires Rex 9.0.0 or newer, but this is Rex 1.0.2-preview.2 (upgrade Rex to turn these features on)\nstore: file <path>: valid\n"},
		{`{"version": 1, "minimum_version": "1.0.0"}`, "policy: managed\nminimum version: 1.0.0 (this is 1.0.2-preview.2)\n" + allowed + "websocket origins: any\nstore: file <path>: valid\n"},
		{`{"version": 1, "websocket_origins": ["https://a.example", "*", "bad", ""]}`, "policy: managed\n" + allowed + "websocket origins: only https://a.example, *, bad, : websocket_origins limits browser origins in the device policy at <path>\nstore: file <path>: valid\n"},
		{`{"version": 1, "websocket_origins": []}`, "policy: managed\n" + allowed + "websocket origins: none: websocket_origins limits browser origins in the device policy at <path>\nstore: file <path>: valid\n"},
		{"{\n  \"allow_tailscale\": false,\n}", untrusted(`the policy has no "version" key (add "version": 1)`)},
		{``, untrusted("the policy is not valid JSON: hujson: line 1, column 1: parsing value: unexpected EOF")},
		{`{"version": 1} {"x":1}`, untrusted("the policy is not valid JSON: hujson: line 1, column 16: invalid character '{' after top-level value")},
		{`[1]`, untrusted("the policy must be a JSON object")},
		{`{"version": 2}`, untrusted("version is 2, but this version of Rex reads only version 1" + newer)},
		{`{"version": 1.0}`, untrusted("version is 1.0, but this version of Rex reads only version 1" + newer)},
		{`{"version": 1e0}`, untrusted("version is 1e0, but this version of Rex reads only version 1" + newer)},
		{`{"version": "1"}`, untrusted("version must be the number 1, not a string" + newer)},
		{`{"version": null}`, untrusted("version must be the number 1, not null" + newer)},
		{`{"version": true}`, untrusted("version must be the number 1, not true or false" + newer)},
		{`{"version": []}`, untrusted("version must be the number 1, not a list" + newer)},
		{`{"version": {}}`, untrusted("version must be the number 1, not an object" + newer)},
		{`{"version": 1, "version": 1}`, untrusted(`the key "version" appears more than once`)},
		{`{"version": 2, "version": 1}`, untrusted("version is 2, but this version of Rex reads only version 1" + newer)},
		{`{"allow_tailscale": "x", "version": 2}`, untrusted("allow_tailscale must be true or false, not a string" + newer)},
		{`{"allow_anonymous": 5, "allow_tailscale": "x", "version": 1}`, untrusted("allow_anonymous must be true or false, not a number" + newer)},
		{`{"version": 1, "allow_tailscale": null}`, untrusted("allow_tailscale must be true or false, not null" + newer)},
		{`{"version": 1, "minimum_version": 1}`, untrusted("minimum_version must be a string, not a number" + newer)},
		{`{"version": 1, "minimum_version": "x"}`, untrusted(`minimum_version "x" is not a version such as "1.1.0"` + newer)},
		{`{"version": 1, "minimum_version": ""}`, untrusted(`minimum_version "" is not a version such as "1.1.0"` + newer)},
		{`{"version": 1, "minimum_version": "1.0.0.0"}`, untrusted(`minimum_version "1.0.0.0" is not a version such as "1.1.0"` + newer)},
		{`{"version": 1, "minimum_version": "V1.0.0"}`, untrusted(`minimum_version "V1.0.0" is not a version such as "1.1.0"` + newer)},
		{`{"version": 1, "websocket_origins": "https://a.example"}`, untrusted("websocket_origins must be a list of strings, not a string" + newer)},
		{`{"version": 1, "websocket_origins": null}`, untrusted("websocket_origins must be a list of strings, not null" + newer)},
		{`{"version": 1, "websocket_origins": ["a", []]}`, untrusted("websocket_origins[1] must be a string, not a list" + newer)},
	} {
		t.Run(c.policy, func(t *testing.T) {
			// given
			// ... a policy file only this account may write
			path := policyFile(t, c.policy)

			// when
			// ... it is read
			got := textOf(policyAt(path), path)

			// then
			// ... it reads as Rex's does
			if got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

func TestMinimumVersionLikeRex(t *testing.T) {
	// Each against 1.0.2-preview.2, as Rex's was: whether it is met.
	for v, met := range map[string]bool{
		"1": true, "1.0": true, "v1.0.0": true, "01.0.0": true, "0.1.0": true, "1.0.1": true, "1.0.0+meta": true,
		"1.0.2-preview.1": true, "1.0.2-preview.2": true, "1.0.2-Preview.2": true, "1.0.2-alpha": true, "1.0.2-preview": true,
		"1.0.2": false, "1.0.2-preview.3": false, "1.0.2-preview.10": false, "1.0.2-rc.1": false, "1.0.2-preview.2.1": false, "9.0.0": false,
	} {
		t.Run(v, func(t *testing.T) {
			// given
			// ... a policy asking for version v
			path := policyFile(t, `{"version": 1, "minimum_version": "`+v+`"}`)

			// when
			// ... it is read by 1.0.2-preview.2
			r := policyAt(path).Rule(Tailscale)

			// then
			// ... Tailscale is allowed when v is met
			if r.Allowed != met {
				t.Errorf("allowed %v, want %v (%s)", r.Allowed, met, r.Reason)
			}
		})
	}
}

func TestPolicyJSONLikeRex(t *testing.T) {
	for _, c := range []struct{ policy, want string }{
		{`{"version": 1, "allow_tailscale": false, "allow_pairing": false}`, `{"managed":true,"rex_version":"1.0.2-preview.2","remote_access":{"allowed":true},"tailscale":{"allowed":false,"cause":"key","key":"allow_tailscale","store":"<path>","reason":"allow_tailscale is false in the device policy at <path>"},"anonymous":{"allowed":true},"pairing":{"allowed":false,"cause":"key","key":"allow_pairing","store":"<path>","reason":"allow_pairing is false in the device policy at <path>"},"websocket_origins":{"any":true},"stores":[{"kind":"file","location":"<path>","state":"valid","policy":{"allow_pairing":false,"allow_tailscale":false,"version":1}}],"warnings":[]}`},
		{`{"version": 1, "allow_remote_access": false, "bogus": 2}`, `{"managed":true,"rex_version":"1.0.2-preview.2","remote_access":{"allowed":false,"cause":"key","key":"allow_remote_access","store":"<path>","reason":"allow_remote_access is false in the device policy at <path>"},"tailscale":{"allowed":false,"cause":"key","key":"allow_remote_access","store":"<path>","reason":"allow_remote_access is false in the device policy at <path>"},"anonymous":{"allowed":false,"cause":"key","key":"allow_remote_access","store":"<path>","reason":"allow_remote_access is false in the device policy at <path>"},"pairing":{"allowed":false,"cause":"key","key":"allow_remote_access","store":"<path>","reason":"allow_remote_access is false in the device policy at <path>"},"websocket_origins":{"any":true},"stores":[{"kind":"file","location":"<path>","state":"valid","policy":{"allow_remote_access":false,"version":1}}],"warnings":["the device policy at <path> has the key \"bogus\", which this version of Rex does not know and ignores (the policy may be written for a newer Rex)"]}`},
		{`{"version": 1, "minimum_version": "9.0.0", "websocket_origins": ["https://a.example"]}`, `{"managed":true,"minimum_version":"9.0.0","rex_version":"1.0.2-preview.2","remote_access":{"allowed":false,"cause":"minimum_version","store":"<path>","reason":"the device policy at <path> requires Rex 9.0.0 or newer, but this is Rex 1.0.2-preview.2 (upgrade Rex to turn these features on)"},"tailscale":{"allowed":false,"cause":"minimum_version","store":"<path>","reason":"the device policy at <path> requires Rex 9.0.0 or newer, but this is Rex 1.0.2-preview.2 (upgrade Rex to turn these features on)"},"anonymous":{"allowed":false,"cause":"minimum_version","store":"<path>","reason":"the device policy at <path> requires Rex 9.0.0 or newer, but this is Rex 1.0.2-preview.2 (upgrade Rex to turn these features on)"},"pairing":{"allowed":false,"cause":"minimum_version","store":"<path>","reason":"the device policy at <path> requires Rex 9.0.0 or newer, but this is Rex 1.0.2-preview.2 (upgrade Rex to turn these features on)"},"websocket_origins":{"any":false,"patterns":[],"cause":"minimum_version","store":"<path>","reason":"the device policy at <path> requires Rex 9.0.0 or newer, but this is Rex 1.0.2-preview.2 (upgrade Rex to turn these features on)"},"stores":[{"kind":"file","location":"<path>","state":"valid","policy":{"minimum_version":"9.0.0","version":1,"websocket_origins":["https://a.example"]}}],"warnings":[]}`},
		{`{"version": 1, "websocket_origins": ["https://a.example"]}`, `{"managed":true,"rex_version":"1.0.2-preview.2","remote_access":{"allowed":true},"tailscale":{"allowed":true},"anonymous":{"allowed":true},"pairing":{"allowed":true},"websocket_origins":{"any":false,"patterns":["https://a.example"],"cause":"key","store":"<path>","reason":"websocket_origins limits browser origins in the device policy at <path>"},"stores":[{"kind":"file","location":"<path>","state":"valid","policy":{"version":1,"websocket_origins":["https://a.example"]}}],"warnings":[]}`},
		{`{"version": 2}`, `{"managed":true,"rex_version":"1.0.2-preview.2","remote_access":{"allowed":false,"cause":"untrusted","store":"<path>","reason":"the device policy at <path> cannot be trusted: version is 2, but this version of Rex reads only version 1 (the policy may be written for a different version of Rex)"},"tailscale":{"allowed":false,"cause":"untrusted","store":"<path>","reason":"the device policy at <path> cannot be trusted: version is 2, but this version of Rex reads only version 1 (the policy may be written for a different version of Rex)"},"anonymous":{"allowed":false,"cause":"untrusted","store":"<path>","reason":"the device policy at <path> cannot be trusted: version is 2, but this version of Rex reads only version 1 (the policy may be written for a different version of Rex)"},"pairing":{"allowed":false,"cause":"untrusted","store":"<path>","reason":"the device policy at <path> cannot be trusted: version is 2, but this version of Rex reads only version 1 (the policy may be written for a different version of Rex)"},"websocket_origins":{"any":false,"patterns":[],"cause":"untrusted","store":"<path>","reason":"the device policy at <path> cannot be trusted: version is 2, but this version of Rex reads only version 1 (the policy may be written for a different version of Rex)"},"stores":[{"kind":"file","location":"<path>","state":"untrusted","error":"version is 2, but this version of Rex reads only version 1 (the policy may be written for a different version of Rex)"}],"warnings":[]}`},
	} {
		t.Run(c.policy, func(t *testing.T) {
			// given
			// ... a policy file only this account may write
			path := policyFile(t, c.policy)

			// when
			// ... it is read as JSON
			b, err := json.Marshal(policyAt(path))

			// then
			// ... it is Rex's JSON
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.ReplaceAll(string(b), path, "<path>"); got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

func TestPolicyFileTrustLikeRex(t *testing.T) {
	const good = `{"version": 1}`
	locked := func(why string) string {
		return "store: file <path>: untrusted: " + why
	}
	for _, c := range []struct {
		name   string
		change func(t *testing.T, path string)
		want   string
	}{
		{"absent", func(t *testing.T, path string) { os.Remove(path) }, "store: file <path>: absent"},
		{"no directory", func(t *testing.T, path string) { os.RemoveAll(filepath.Dir(path)) }, "store: file <path>: absent"},
		{"others may write it", func(t *testing.T, path string) { os.Chmod(path, 0o646) },
			locked(`the file <path> has mode 0646, which lets its group or other users write it (to fix, run: sudo chmod go-w "<path>")`)},
		{"its group may write it", func(t *testing.T, path string) { os.Chmod(path, 0o664) },
			locked(`the file <path> has mode 0664, which lets its group or other users write it (to fix, run: sudo chmod go-w "<path>")`)},
		{"others may write its directory", func(t *testing.T, path string) { os.Chmod(filepath.Dir(path), 0o777) },
			locked(`the directory <dir> has mode 0777, which lets its group or other users write it (to fix, run: sudo chmod go-w "<dir>")`)},
		{"a sticky directory others may write", func(t *testing.T, path string) { os.Chmod(filepath.Dir(path), 0o777|os.ModeSticky) },
			locked(`the directory <dir> has mode 0777, which lets its group or other users write it (to fix, run: sudo chmod go-w "<dir>")`)},
		{"the file before its directory", func(t *testing.T, path string) { os.Chmod(path, 0o666); os.Chmod(filepath.Dir(path), 0o777) },
			locked(`the file <path> has mode 0666, which lets its group or other users write it (to fix, run: sudo chmod go-w "<path>")`)},
		{"executable", func(t *testing.T, path string) { os.Chmod(path, 0o755) }, "store: file <path>: valid"},
		{"a link", func(t *testing.T, path string) {
			os.Rename(path, path+".real")
			os.Symlink(path+".real", path)
		}, locked(`the file <path> is a symbolic link, but it must be a regular file (copy the file into place instead. On NixOS, give its environment.etc entry a mode, such as "0644", so that NixOS copies the file instead of linking it)`)},
		{"a link to nothing", func(t *testing.T, path string) { os.Remove(path); os.Symlink("/nonexistent", path) },
			locked(`the file <path> is a symbolic link, but it must be a regular file (copy the file into place instead. On NixOS, give its environment.etc entry a mode, such as "0644", so that NixOS copies the file instead of linking it)`)},
		{"a directory", func(t *testing.T, path string) { os.Remove(path); os.Mkdir(path, 0o755) },
			locked("the file <path> is not a regular file (its type is d---------)")},
		{"a FIFO", func(t *testing.T, path string) { os.Remove(path); syscall.Mkfifo(path, 0o644) },
			locked("the file <path> is not a regular file (its type is p---------)")},
		{"unreadable", func(t *testing.T, path string) { os.Chmod(path, 0o200) },
			locked(`this account cannot read the file <path> (to fix, make it readable by everyone: sudo chmod 0644 "<path>")`)},
		{"too large", func(t *testing.T, path string) {
			os.WriteFile(path, append(bytes.Repeat([]byte(" "), maxSize), good...), 0o644)
		}, locked("the policy is larger than 1048576 bytes")},
		{"a linked directory", func(t *testing.T, path string) {
			dir := filepath.Dir(path)
			os.Rename(dir, dir+".real")
			os.Symlink(dir+".real", dir)
		}, "store: file <path>: valid"},
	} {
		t.Run(c.name, func(t *testing.T) {
			// given
			// ... a good policy file, changed
			path := policyFile(t, good)
			c.change(t, path)
			t.Cleanup(func() { os.Chmod(filepath.Dir(path), 0o755) })

			// when
			// ... it is read
			got := textOf(policyAt(path), path)

			// then
			// ... its store reads as Rex's does
			if !strings.Contains(got, c.want+"\n") {
				t.Errorf("got\n%s\nwant a line\n%s", got, c.want)
			}
		})
	}
}

func TestPolicyFileOwnerLikeRex(t *testing.T) {
	// given
	// ... a good policy file another account must own
	path := policyFile(t, `{"version": 1}`)
	p := read([]store{fileStore{path: path, owner: uint32(os.Getuid()) + 1}}, rexVersion)

	// when
	// ... it is read
	got := textOf(p, path)

	// then
	// ... it cannot be trusted, and locks everything
	want := "store: file <path>: untrusted: the file <path> is owned by uid " + strconv.Itoa(os.Getuid()) + `, but must be owned by root (to fix, run: sudo chown root "<path>")` + "\n"
	if !strings.Contains(got, want) || !strings.Contains(got, "tailscale: locked: the device policy at <path> cannot be trusted") {
		t.Errorf("got\n%s\nwant a line\n%s", got, want)
	}
}

func TestNoPolicyLikeRex(t *testing.T) {
	// given
	// ... no policy file
	path := filepath.Join(t.TempDir(), "rex", "device-policy.jsonc")

	// when
	// ... it is read, as text and JSON
	p := policyAt(path)
	text := textOf(p, path)
	b, err := json.Marshal(p)

	// then
	// ... it is Rex's report of no policy
	if err != nil {
		t.Fatal(err)
	}
	if want := "policy: none\nremote access: allowed\ntailscale: allowed\nanonymous listeners: allowed\npairing: allowed\nwebsocket origins: any\nstore: file <path>: absent\n"; text != want {
		t.Errorf("got\n%s\nwant\n%s", text, want)
	}
	if want := `{"managed":false,"rex_version":"1.0.2-preview.2","remote_access":{"allowed":true},"tailscale":{"allowed":true},"anonymous":{"allowed":true},"pairing":{"allowed":true},"websocket_origins":{"any":true},"stores":[{"kind":"file","location":"<path>","state":"absent"}],"warnings":[]}`; strings.ReplaceAll(string(b), path, "<path>") != want {
		t.Errorf("got\n%s\nwant\n%s", b, want)
	}
}

// The expected texts are Rex 1.1.0-preview.3's rex server status, run as
// root in a Linux container with each policy at the path, written <path>,
// and --tailscale, --allow-anonymous and --extra-listen 127.0.0.1:0 asked
// for.
func TestStatusTextLikeRex(t *testing.T) {
	const at = "in the device policy at <path>"
	for _, c := range []struct{ name, policy, want string }{
		{"no policy", ``, "policy: none\n"},
		{"everything turned off", `{"version": 1, "allow_remote_access": false, "allow_tailscale": false, "allow_anonymous": false, "allow_pairing": false, "websocket_origins": ["https://a.example"], "minimum_version": "1.0.0"}`,
			"policy: managed\n" +
				"  remote access: locked: allow_remote_access is false " + at + "\n" +
				"  tailscale: locked: allow_tailscale is false " + at + "\n" +
				"  anonymous listeners: locked: allow_anonymous is false " + at + "\n" +
				"  pairing: locked: allow_pairing is false " + at + "\n" +
				"  websocket origins: only https://a.example: websocket_origins limits browser origins " + at + "\n" +
				"  turned off at start: --tailscale\n  turned off at start: --allow-anonymous\n  turned off at start: --extra-listen 127.0.0.1:0\n"},
		{"no websocket origins", `{"version": 1, "websocket_origins": []}`,
			"policy: managed\n  websocket origins: none: websocket_origins limits browser origins " + at + "\n"},
		{"untrusted", `{"version": 2}`, func() string {
			r := "the device policy at <path> cannot be trusted: version is 2, but this version of Rex reads only version 1 (the policy may be written for a different version of Rex)"
			return "policy: managed\n  remote access: locked: " + r + "\n  tailscale: locked: " + r + "\n  anonymous listeners: locked: " + r + "\n  pairing: locked: " + r + "\n  websocket origins: none: " + r + "\n" +
				"  turned off at start: --tailscale\n  turned off at start: --allow-anonymous\n  turned off at start: --extra-listen 127.0.0.1:0\n"
		}()},
	} {
		t.Run(c.name, func(t *testing.T) {
			// given
			// ... a server status reporting the policy, as the CLI reads it
			path := policyFile(t, c.policy)
			if c.policy == "" {
				path = filepath.Join(t.TempDir(), "rex", "device-policy.jsonc")
			}
			p := policyAt(path)
			var off []Item
			for _, a := range []struct {
				name, source string
				f            Feature
			}{{"--tailscale", "--tailscale", Tailscale}, {"--allow-anonymous", "--allow-anonymous", Anonymous}, {"127.0.0.1:0", "--extra-listen", Anonymous}} {
				if err := p.Check(a.f); err != nil {
					off = append(off, NewItem(a.name, a.source, err))
				}
			}
			b, err := json.Marshal(p.Status(true, off, nil))
			if err != nil {
				t.Fatal(err)
			}
			var st *Status
			if err := json.Unmarshal(b, &st); err != nil {
				t.Fatal(err)
			}

			// when
			// ... it is written as text
			var w bytes.Buffer
			st.WriteText(&w)

			// then
			// ... it is Rex's
			if got := strings.ReplaceAll(w.String(), path, "<path>"); got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

func TestStatusTextNeedsRestartLikeRex(t *testing.T) {
	// given
	// ... a server status reporting an untrusted policy, which turns off
	// the TCP primary listener the server keeps, as the CLI reads it
	path := policyFile(t, `{"version": 2}`)
	p := policyAt(path)
	b, err := json.Marshal(p.Status(true, nil, []Item{NewItem("http://127.0.0.1:47298", "--listen", p.Check(Anonymous))}))
	if err != nil {
		t.Fatal(err)
	}
	var st *Status
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}

	// when
	// ... it is written as text
	var w bytes.Buffer
	st.WriteText(&w)

	// then
	// ... it is Rex 1.1.0-preview.3's, which lists the listener for a
	// restart
	r := "the device policy at <path> cannot be trusted: version is 2, but this version of Rex reads only version 1 (the policy may be written for a different version of Rex)"
	want := "policy: managed\n  remote access: locked: " + r + "\n  tailscale: locked: " + r + "\n  anonymous listeners: locked: " + r + "\n  pairing: locked: " + r + "\n  websocket origins: none: " + r + "\n" +
		"  needs restart: --listen http://127.0.0.1:47298: " + r + "\n"
	if got := strings.ReplaceAll(w.String(), path, "<path>"); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}
