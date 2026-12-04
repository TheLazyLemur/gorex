//go:build darwin || linux

package rex

import "slices"

// check is rex config check with args, its notes compared by place.
func check(args ...string) cliCase {
	return cliCase{args: append([]string{"config", "check"}, args...), notes: true}
}

// checkWords is check whose diagnostics are compared by place too.
func checkWords(args ...string) cliCase {
	cc := check(args...)
	cc.words = true
	return cc
}

// fixture is a configuration file of testdata/config, by its path from
// the directory the tests run in, which each CLI shows as it is.
func fixture(name string) string { return "testdata/config/" + name }

// checkCases are unit 3.2's rex config check: the account's file, a file
// named, or REX_CONFIG's or XDG_CONFIG_HOME's, loaded by the CLI itself,
// with or without a server.
func checkCases() []cliCase {
	cases := []cliCase{
		check(), check("--json"),
		check(fixture("ok.lua")),
		check(fixture("nosuch.lua")),
		check(fixture("")),
		check(fixture("syntax.lua")), check(fixture("syntax.lua"), "--json"),
		check(fixture("syntaxline.lua")),
		check(fixture("runtime.lua")), check(fixture("runtime.lua"), "--json"),
		check(fixture("raised.lua")),
		check(fixture("level0.lua")),
		check(fixture("multiline.lua")),
		check(fixture("nested.lua")),
		check(fixture("requires.lua")), check(fixture("requires.lua"), "--json"),
		check(fixture("modsyntax.lua")),
		check(fixture("missing.lua")),
		check(fixture("dofile.lua")),
		checkWords(fixture("nomodule.lua")),
		checkWords(fixture("frame.lua")), checkWords(fixture("frame.lua"), "--json"),
		checkWords(fixture("queue.lua")),
		checkWords(fixture("on.lua")), checkWords(fixture("on.lua"), "--json"),
		checkWords(fixture("popen.lua")),
		checkWords(fixture("execute.lua")),
		checkWords(fixture("exit.lua")),
		checkWords(fixture("failsthenerror.lua")),
		check("a", "b"),
		check("--bogus"),
	}
	env := func(kv ...string) func() []string { return func() []string { return kv } }
	other := check()
	other.files, other.env = map[string]string{"other.lua": "print(\"other\")\n", "xdg/rex/init.lua": "print(\"xdg\")\n"}, env("REX_CONFIG=<dir>/other.lua")
	xdg := check()
	xdg.env = env("XDG_CONFIG_HOME=<dir>/xdg")
	both := check("--json")
	both.env = env("REX_CONFIG=<dir>/other.lua", "XDG_CONFIG_HOME=<dir>/xdg")
	none := check()
	none.env = env("REX_CONFIG=<dir>/nosuch.lua")
	return append(cases, other, xdg, both, none)
}

// configCases are unit 3.2's rex config reload, keymap and check where a
// server runs: the server loads init.lua in its socket's directory, and
// reports what it finds.
func configCases() []cliCase {
	load := func(text string, args ...string) cliCase {
		return cliCase{args: args, files: map[string]string{"init.lua": text}}
	}
	return slices.Concat(checkCases(), []cliCase{
		load("local x = nil\nx.y = 1\n", "config", "reload"),
		{args: []string{"config", "reload", "--json"}},
		{args: []string{"keymap"}},
		{args: []string{"keymap", "--json"}},
		load("require(\"keys\")\n", "config", "reload"),
		{args: []string{"config", "reload"}, files: map[string]string{"keys.lua": "error(\"in keys\")\n"}},
		load("print(\"fine\")\n", "config", "reload", "--json"),
		{args: []string{"keymap"}},
		load("x = = 1\n", "config", "reload"),
		{args: []string{"keymap", "--json"}},
		{args: []string{"config", "check", "<dir>/init.lua"}, notes: true},
		{args: []string{"config", "reload"}, files: map[string]string{"init.lua": gone}},
		{args: []string{"keymap"}},
	})
}
