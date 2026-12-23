//go:build darwin || freebsd || linux || windows

package rex

import (
	"os"
	"slices"
)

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

// withStdin is cc with stdin piped to it.
func withStdin(cc cliCase, stdin string) cliCase {
	cc.stdin = stdin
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
		check(fixture("resume.lua")), check(fixture("resume.lua"), "--json"),
		checkWords(fixture("settings.lua")), checkWords(fixture("settings.lua"), "--json"),
		check(fixture("members.lua")), check(fixture("members.lua"), "--json"),
		check(fixture("rules.lua")), check(fixture("rules.lua"), "--json"),
		check(fixture("resumedirs.lua")), check(fixture("resumedirs.lua"), "--json"),
		check(fixture("matchers.lua")), check(fixture("matchers.lua"), "--json"),
		checkWords(fixture("matcherflaws.lua")), checkWords(fixture("matcherflaws.lua"), "--json"),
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
		withStdin(checkWords(fixture("stdin.lua")), "return 'read from stdin'\n"),
		checkWords(fixture("failsthenerror.lua")),
		checkWords(fixture("execsession.lua")),
		checkWords(fixture("execfail.lua")),
		check(fixture("plugins.lua")), check(fixture("plugins.lua"), "--json"),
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
	}, keyCases())
}

// keyCases are unit 3.3's: each configuration file of keys checked, then
// loaded by the server, whose keymap the CLI shows, for a request of the
// file's when it has one; then loads that stop with an error, which
// leave the keymap of the last load that ran to its end.
func keyCases() []cliCase {
	var cases []cliCase
	for _, f := range keyFiles {
		text, err := os.ReadFile(fixture(f.name + ".lua"))
		if err != nil {
			panic(err)
		}
		request := []string{}
		if f.request != "" {
			request = []string{"--request", fixture(f.request + ".json")}
		}
		cases = append(cases, checkWords(fixture(f.name+".lua"), "--json"), checkWords(fixture(f.name+".lua")),
			cliCase{args: []string{"config", "reload", "--json"}, files: map[string]string{"init.lua": string(text)}, words: true},
			cliCase{args: slices.Concat([]string{"keymap", "--json"}, request), words: true},
			cliCase{args: slices.Concat([]string{"keymap"}, request), words: true})
	}
	// A file that never ends stops after 5 seconds, as one that raises an
	// error does.
	for _, name := range append(slices.Clone(keptFiles), "forever.lua") {
		text, err := os.ReadFile(fixture(name))
		if err != nil {
			panic(err)
		}
		cases = append(cases, cliCase{args: []string{"config", "reload"}, files: map[string]string{"init.lua": string(text)}, words: true},
			cliCase{args: []string{"keymap"}, words: true})
	}
	return cases
}

// keyFiles are unit 3.3's configuration files of testdata/config, each
// by its name, and the client.keymap request its keymap is resolved for,
// by the name of its file there, when it has one.
var keyFiles = []struct{ name, request string }{
	{"keys", ""}, {"spell", ""}, {"bindargs", ""}, {"bindnan", ""}, {"bindnumbers", ""}, {"bindmistakes", ""},
	{"bindnames", "names"}, {"dups", "names"}, {"fns", "names"}, {"fnorder", ""}, {"fnunbind", ""}, {"unbind", ""},
	{"unbindforms", ""}, {"modes", ""}, {"modefns", ""}, {"sequences", ""}, {"mix", "mix"}, {"layers", "layers"},
	{"ok", "defaultsonly"}, {"bindnoaction", ""},
}

// keptFiles are configuration files loaded in turn, of which those that
// stop with an error leave the keymap of the last that loaded a file to
// its end, or with none, their own.
var keptFiles = []string{"fail1.lua", "fail2.lua", "good.lua", "fail4.lua", "empty.lua", "fail6.lua"}
