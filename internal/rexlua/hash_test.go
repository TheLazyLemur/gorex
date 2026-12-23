package rexlua

import (
	"os"
	"path/filepath"
	"testing"
)

// TestKeymapHash checks that a load's hash is Rex's: each want is what
// Rex 1.1.0-preview.2's server.config_reload gave for the same files.
func TestKeymapHash(t *testing.T) {
	cases := []struct {
		name  string
		main  string
		files map[string]string
		want  string
	}{
		{"empty", "init.lua", map[string]string{"init.lua": ""}, "008c642c2565f01c867b8a840adb23d32df84a88bf6be339f9af4cb12b653b9f"},
		{"binding", "init.lua", map[string]string{"init.lua": "rex.bind(\"cmd+k\", \"x\")\n"}, "27624983ec6e5ae5ca8a5acc9755f134d55ea25dcca13c014018cdbde8b62827"},
		{"binding on line 2", "init.lua", map[string]string{"init.lua": "local f = function() end\nrex.bind(\"cmd+k\", \"x\")\n"}, "01212ab83d6c5084ea4a639c7ffe1e3c9913745fa829ed7d08afab5fcebc6ec3"},
		{"file named otherwise", "other.lua", map[string]string{"other.lua": "rex.bind(\"cmd+k\", \"x\")\n"}, "8a7b415047545f6202508ab21573fe53426eee00d487f03cd997e38f3d9b517e"},
		{"warning", "init.lua", map[string]string{"init.lua": "rex.set(\"a.b\", 1)\n"}, "a86f06c85fca3b63aa3d79d489936a298a0ae637ac82280721c3a67b36bda908"},
		{"warning and error", "init.lua", map[string]string{"init.lua": "rex.set(\"a.b\", 1)\nrex.bind({}, \"x\")\n"}, "12920d8d57686dd0146956cee17c154d5f4d1a74b5768880a7e512b8889660f1"},
		{"removals", "init.lua", map[string]string{"init.lua": "rex.unbind(\"cmd+k\")\nrex.unbind(\"cmd+j\", \"x\")\nrex.unbind{mode = \"m\"}\n"}, "4aeea0222ded8202420a340d8bdaee1abb298508aa28cb2c36a98b4e8c502a63"},
		{"whole mode removed", "init.lua", map[string]string{"init.lua": "rex.unbind{mode = \"m\"}\n"}, "7792e1421fbfad1e3bd12671d73aa24e7c0d667a38b10c3504dd2161098f42df"},
		{"declared mode removed", "init.lua", map[string]string{"init.lua": "rex.mode(\"m\")\nrex.unbind{mode = \"m\"}\n"}, "35a3f805551a53ff633db55491c7bb88172c26a1d4deb102fbbf598d837c71ba"},
		{"modes", "init.lua", map[string]string{"init.lua": "rex.mode(\"m\")\nrex.mode(\"n\", {exclusive = true})\nrex.bind(\"n:cmd+k\", \"x\")\n"}, "c45fd363a0c5b414676540e789d2ad11e12a91c25ecff15e85a4b2e72f1a5d46"},
		{"binding in a mode", "init.lua", map[string]string{"init.lua": "rex.mode(\"m\")\nrex.bind(\"m/cmd+k\", \"x\")\n"}, "cde3c75ede3e6c4c00dfd602d29e5e5d50b22c1dcf5bbd184532688f46f80950"},
		{"binding in an undeclared mode", "init.lua", map[string]string{"init.lua": "rex.bind(\"q/cmd+k\", \"x\")\n"}, "e264fbdab259f1b9b700956e8c799ee10a6e1ffd34cc09997143ea8df4f1b7e2"},
		{"function", "init.lua", map[string]string{"init.lua": "rex.bind(\"cmd+k\", function() end)\n"}, "847f8e08d5229d470ad7864ba21f16dcadd9b54600a19d2628436857f6244268"},
		{"function unbound", "init.lua", map[string]string{"init.lua": "rex.bind(\"cmd+k\", function() end)\nrex.unbind(\"cmd+k\")\n"}, "a27978baf4fb06217ed811f37fe8b640556d84187a824797d66ecc4e21e43898"},
		{"action", "init.lua", map[string]string{"init.lua": "rex.action{name = \"foo\", title = \"Foo <&>\", run = function() end}\n"}, "3ad6aff6eb7c3202f682ba3089e4bedde61afd31d09fac0fb7e8fd261980fdc8"},
		{"action and arguments", "init.lua", map[string]string{"init.lua": "rex.action{name = \"foo\", title = \"Foo <&>\", run = function() end}\nrex.bind(\"cmd+k\", \"foo\", {a = 1, b = \"<x>\"})\n"}, "c60c68a99014033485fba6b2e5e4222b0b087e730e3f7da2ed4731a3d5a72353"},
		{"arguments", "init.lua", map[string]string{"init.lua": "rex.bind(\"cmd+k\", \"x\", {b = \"<x>\", a = 1})\n"}, "1f0d6091be3061eb71fb21e8dc3c7bacb21c91e44392f0d95a87530c88d18540"},
		{"sequence", "init.lua", map[string]string{"init.lua": "rex.bind(\"cmd+k>cmd+j>a\", \"x\")\n"}, "d5d2e189449a9601877d07c675ceb7d734775f16d481a764adad88be2fa03003"},
		{"timer", "init.lua", map[string]string{"init.lua": "rex.after(60, function() end)\n"}, "fa2c5ebc3156bdce454e7be84d94c69abde5c77a8b6a3b924cfcbc2017989832"},
		{"timer cancelled", "init.lua", map[string]string{"init.lua": "rex.after(60, function() end):cancel()\n"}, "008c642c2565f01c867b8a840adb23d32df84a88bf6be339f9af4cb12b653b9f"},
		{"function, then an error", "init.lua", map[string]string{"init.lua": "rex.bind('cmd+k',function() end)\nerror('x')\n"}, "6cc94697bf9449b33e244a7e6390db70b33d018a97a299a87c7361c964dbc226"},
		{"action, then an error", "init.lua", map[string]string{"init.lua": "rex.action{name='a',title='A',run=function() end}\nerror('x')\n"}, "dabad8890c1da6350d14f233898e22034e956cea79af47156d074777b85ae884"},
		{"module", "init.lua", map[string]string{"init.lua": "require(\"keys\")\n", "keys.lua": "rex.bind(\"cmd+j\", \"y\")\n"}, "e186ec4d7bd0c3ffecc9de687865782fbda0094e821c68e91ddd824ef4940dbd"},
		{"module in a directory", "init.lua", map[string]string{"init.lua": "require(\"mods.sub\")\n", "mods/sub.lua": "rex.bind(\"cmd+l\", \"z\")\n"}, "d06f2a5bcd8a5457d9e550e63b1200f4fc6164ae2be64536b288f89915995db8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// given
			// ... the files in a directory of their own
			dir := t.TempDir()
			for name, text := range tc.files {
				path := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			// when
			// ... the main one loads
			c := LoadConfig(filepath.Join(dir, tc.main), nil, nil)
			defer c.Close()

			// then
			// ... its hash is Rex's
			if c.Hash != tc.want {
				t.Errorf("hash %s, want %s; diagnostics %v", c.Hash, tc.want, c.Diagnostics)
			}
		})
	}
}

// TestKeymapHashTooDeep checks that a binding whose arguments nest deeper
// than encoding/json goes loads, with a hash of its own, as Rex's does.
func TestKeymapHashTooDeep(t *testing.T) {
	// given
	// ... a file that binds a key with arguments nested as deep as
	// rex.bind takes
	path := filepath.Join(t.TempDir(), "init.lua")
	text := "local t = {}\nlocal c = t\nfor i = 1, 9998 do c.a = {} c = c.a end\nrex.bind(\"cmd+k\", \"x\", t)\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}

	// when
	// ... it loads
	c := LoadConfig(path, nil, nil)
	defer c.Close()

	// then
	// ... the key is bound, and the load has a hash
	if c.Failed || len(c.Bindings) != 1 || len(c.Hash) != 64 {
		t.Errorf("failed %v, %d bindings, hash %q; diagnostics %v", c.Failed, len(c.Bindings), c.Hash, c.Diagnostics)
	}
}
