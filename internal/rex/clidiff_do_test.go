//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
)

// e is rex do -e with code, and more arguments after it.
func e(code string, more ...string) cliCase {
	return cliCase{args: append([]string{"do", "-e", code}, more...)}
}

// argv is standin with steps as a Lua table, for rex.exec.
func argv(steps ...string) string {
	words := make([]string, 0, len(steps)+1)
	for _, w := range standin(steps...) {
		words = append(words, strconv.Quote(w))
	}
	return "{" + strings.Join(words, ", ") + "}"
}

// lua is rex do running testdata/scripts/lua/name.lua, whose each line
// prints what a probe of Lua 5.1 gave.
func lua(name string) cliCase {
	return cliCase{args: []string{"do", "testdata/scripts/lua/" + name + ".lua"}}
}

// doCases are unit 3.4's rex do: scripts run in the CLI, with arguments,
// results, errors and rex.stop; the script API's calls, layouts, JSON,
// programs, timers and events; the configuration file's actions run by
// name, through the server, and a file's run with --action.
func doCases() []cliCase {
	var w struct{ session, block string }
	inBlock := func() []string { return []string{"REX_BLOCK=" + w.block} }
	inSession := func() []string { return []string{"REX_SESSION=" + w.session} }
	at := func(cc cliCase, env func() []string) cliCase { cc.env = env; return cc }
	actions, err := os.ReadFile(fixture("actions.lua"))
	if err != nil {
		panic(err)
	}
	probe, err := os.ReadFile(fixture("whereprobe.lua"))
	if err != nil {
		panic(err)
	}
	whereScript, err := os.ReadFile(fixture("wherescript.lua"))
	if err != nil {
		panic(err)
	}
	labelled := func(label string) func(*testing.T, *Client) {
		return func(t *testing.T, c *Client) {
			must(t, c, "session.attach", map[string]any{"session_id": w.session}, nil)
			must(t, c, "session.set_label", map[string]any{"session_id": w.session, "label": label}, nil)
		}
	}
	// anotherApp connects a second app until the run ends.
	anotherApp := func(t *testing.T, c *Client) {
		app, err := dialApp(c.hc)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { app.Close() })
	}
	noSuchClient := func() []string { return []string{"REX_CLIENT=client:00000000-0000-0000-0000-000000000000"} }
	// belled opens a window whose program rings the bell.
	belled := func(t *testing.T, c *Client) {
		must(t, c, "session.attach", map[string]any{"session_id": w.session}, nil)
		must(t, c, "session.new_window", map[string]any{"session_id": w.session, "layout": json.RawMessage(`{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":` + standinJSON("print", "\a", "sleep", "600") + `,"cwd":` + jsonString(testWork) + `}}}`)}, nil)
	}
	// me is the client that the case's server shows c as, labelled.
	var me string
	named := func(t *testing.T, c *Client) {
		me = c.ID
		must(t, c, "client.set_label", map[string]any{"label": "actor"}, nil)
	}
	asMe := func() []string { return []string{"REX_CLIENT=" + me} }
	return []cliCase{
		// results and errors
		e("return 1+1"),
		e("return { name = 'rex', tabs = { 1, 2 } }"),
		e("return { name = 'rex', tabs = { 1, 2 } }", "--json"),
		e("return 'hi'"), e("return nil"), e("return true"), e("return {}"), e("return 1, 2"),
		e("return {1, nil, 3}"), e("return 3.0"), e("return 2^53"), e("return 1e300*10"),
		e("return {['<a>']='&'}"), e("return {[1.5]=1}"),
		e("return 0/0"), e("return function() end"),
		e("error('no tests found', 0)"), e("error('boom')"), e("x = = 1"), e("local x = nil return x.y"),
		e("rex.stop(3)"), e("rex.stop()"), e("rex.stop(300)"), e("rex.stop(-1)"), e("rex.stop(2.5)"),
		e("pcall(rex.stop, 4) return 'after'"), e("return {pcall(function() rex.stop(3) end)}"),
		e("print('printed') io.write('w') return 5"),
		// Lua as Rex's computes, prints and fails (story 94)
		lua("numbers"), lua("tonumber"), lua("syntax"), lua("strings"), lua("tables"), lua("coroutines"), lua("library"), lua("huge"),
		// os.exit ends a script as rex.stop does, and a script reads
		// stdin (story 95)
		e("os.exit()"), e("os.exit(3)"), e("os.exit(true)"), e("os.exit(false)"), e("os.exit(300)"), e("os.exit(-1)"),
		e("os.exit(2.5)"), e("os.exit('x')"), e("os.exit(math.huge)"), e("os.exit(0/0)"), e("os.exit(3, true)"),
		e("os.exit(2^31-1)"), e("os.exit(2^31)"), e("os.exit(-2^31)"), e("os.exit(-2^31-1)"), e("rex.stop(2^31)"),
		e("print(pcall(os.exit, 2.5)) print(pcall(os.exit, 1e15)) print(pcall(rex.stop, true)) print(pcall(rex.stop, 2^63))"),
		e("print(pcall(os.exit, 4)) print('after')"), e("print('before') io.write('partial') os.exit(5)"),
		e("rex.after(0.1, function() os.exit(6) end) print('top')"), e("return 1, os.exit(8)"),
		{args: []string{"do", "-e", "print(io.read()) print(io.read('*n')) for l in io.lines() do print('line', l) end print(io.read())"}, stdin: "first\n42 rest\nl3\n"},
		{args: []string{"do", "-e", "print(io.read('*a'))"}, stdin: "all\nof it\n"},
		{args: []string{"do", "-e", "print(io.stdin:read('*l'), io.input() == io.stdin)"}, stdin: "first\n"},
		{args: []string{"do", "-e", "print(dofile())"}, stdin: "return 'ran', 2\n"},
		{args: []string{"do", "-e", "local f, e = loadfile() print(type(f), e) print(f())"}, stdin: "return 'loaded'\n"},
		e("rex.log('hello') rex.log('warn', 'careful') rex.log('debug', 'dbg') rex.log('error', 'bad') rex.log('deploy', 42) rex.log('bogus', nil) rex.log('warn', 'a', 'b')"),
		// arguments
		e("return rex.args", "a=1", "b=true", "c=x", "d=1.5", "e=", "f=null", "g=[1]", `h={"a":1}`),
		e("return rex.args", "--args", `{"name":"true"}`),
		e("return rex.args"),
		e("return rex.args", "--args", `{"name":"true"}`, "x=1"),
		e("return rex.args", "--args", "[1]"), e("return rex.args", "--args", "bad"),
		e("return rex.args", "novalue"), e("return rex.args", "=1"),
		{args: []string{"do"}},
		{args: []string{"do", "-e", "return 1", "extra.lua"}},
		{args: []string{"do", "--origin", "bogus", "-e", "return 1"}},
		{args: []string{"do", "--for", "bad", "-e", "return 1"}},
		{args: []string{"do", "--action", "x", "-e", "return 1"}},
		{args: []string{"do", "nosuch.lua"}},
		{args: []string{"do", "./nosuch"}},
		{args: []string{"do", "testdata/scripts/double.lua", "n=21"}},
		{args: []string{"do", "testdata/scripts/greet.lua", "name=rex"}},
		{args: []string{"do", "testdata/scripts/fails.lua"}},
		{args: []string{"do", "-"}, stdin: "return 'from stdin'\n"},
		// where it runs, and the rex table there
		e("return {s=rex.session_id, b=rex.block_id}"),
		// rex.match comes with phase 5, rex.server and rex.servers with
		// phase 6, Rex's Custom UI, rex.ui, is not GoRex's, and rex.profile
		// comes with Rex 1.1.0-preview.3.
		e("local t = {} for k in pairs(rex) do if k ~= 'match' and k ~= 'server' and k ~= 'servers' and k ~= 'ui' and k ~= 'profile' then t[#t+1]=k end end table.sort(t) return t", "--json"),
		e("local t = {} for k in pairs(rex.layout) do t[#t+1]=k end table.sort(t) return t"),
		e("local t = {} for _, k in ipairs{'view', 'list_blocks', 'describe_block', 'new_block', 'detach_block', 'list_clients', 'own_block', 'disown_block', 'set_label', 'set_window_label', 'set_block_label', 'new_window', 'new_layer', 'float_block', 'resize_layer', 'set_layer_state', 'raise_layer', 'lower_layer', 'close_layer', 'close_window', 'move_window', 'new_split', 'focus_block', 'zoom_block', 'move_block', 'swap_blocks', 'focus_direction', 'focus_next_pane', 'focus_previous_pane', 'focus_next_window', 'focus_previous_window', 'focus_window', 'resize_pane', 'attach', 'detach', 'help', 'destroy', 'move', 'bootstrap', 'transfer_window', 'create', 'list', 'bogus'} do t[#t+1] = k .. ' ' .. type(rex.session[k]) end return t", "--json"),
		{args: []string{"ls"}, setup: func(t *testing.T, c *Client) { w.session, w.block = catSession(t, c, "w") }},
		at(e("return {s=rex.session_id, b=rex.block_id}"), inBlock),
		at(e("return {s=rex.session_id, b=rex.block_id}"), inSession),
		// Rex's "Where Each Function Works" table at a script's top level
		// and in its timer; whereSteps check the server's places
		at(cliCase{args: []string{"do", "<dir>/wherescript.lua"}, files: map[string]string{"whereprobe.lua": string(probe), "wherescript.lua": string(whereScript)}, words: true}, inBlock),
		{args: []string{"do", "-s", "w", "-e", "return {s=rex.session_id, b=rex.block_id}"}},
		// rex.client_id: the client -C or REX_CLIENT names, else nil
		e("return {rex.client_id, type(rex.client_id)}"),
		{args: []string{"-C", "actor", "do", "-e", "return {rex.client_id, type(rex.client_id)}"}, setup: named},
		{args: []string{"-C", "actor", "do", "-e", "return rex.client_id"}, env: asMe},
		{args: []string{"do", "-e", "return rex.client_id"}, env: asMe},
		{args: []string{"-C", "nosuch", "do", "-e", "return rex.client_id"}},
		// -C does not make it the client rex.client calls default to
		{args: []string{"-C", "actor", "do", "-e", "return {rex.client.set_label{label='x'}}"}},
		{args: []string{"-C", "actor", "do", "-e", "return {rex.client.undo_close{}}"}},
		{args: []string{"-C", "actor", "do", "-e", "rex.after(0.05, function(ctx) print(ctx.client_id, (select(2, rex.client.set_label{label='x'})):find('is not accepted', 1, true) ~= nil) rex.stop() end)"}},
		{args: []string{"-C", "actor", "do", "--for", "5s", "-e", "rex.on('session_label_changed', function(ctx) print(ctx.client_id, rex.client.set_label{label='x'}) rex.stop(4) end)"}, env: inSession, during: labelled("five")},
		{args: []string{"-C", "actor", "do", "<dir>/init.lua", "--action", "where"}, words: true},
		{args: []string{"do", "-b", "zzz", "-e", "return 1"}},
		{args: []string{"do", "-s", "zzz", "-e", "return 1"}},
		// calls
		e("local v, e = rex.session.view{} return {e=e}"),
		e("local v, e = rex.call('session.list') return {v=v, e=e}"),
		e("local v, e = rex.call('nosuch.method') return {e=e}"),
		e("local v, e = rex.call(5) return {e=e}"),
		e("local v, e = rex.call() return {e=e}"),
		e("local v, e = rex.block.call('com.superlogical.terminal', 'title', {}) return {v=v, e=e}"),
		at(e("local v, e = rex.session.view{} return {e=e, n=#v.windows, label=v.label}"), inBlock),
		at(e("local v, e = rex.session.view() return {ok=v~=nil, e=e}"), inBlock),
		at(e("local v, e = rex.block.call('com.superlogical.terminal', 'title') return {v=v, e=e}"), inBlock),
		at(e("local v, e = rex.block.call('com.superlogical.terminal', 'nosuch', {}) return {v=v, e=e}"), inBlock),
		at(e("return {rex.session.set_block_label{block_id=rex.block_id, label='renamed'}}"), inBlock),
		at(e("return type(rex.session.nosuch)"), inBlock),
		at(e("rex.session.nosuch{}"), inBlock),
		// rex.block's handles: of the current block, an ID, a label or a
		// handle, whose methods act on their block
		e("return {type(rex.block), getmetatable(rex.block) ~= nil, type(rex.block.call), select(2, pcall(rex.block)), {rex.block('nolabel')}, {rex.block('block:00000000-0000-0000-0000-000000000000')}}"),
		e("return {select(2, pcall(rex.block, 5)), select(2, pcall(rex.block, {})), select(2, pcall(rex.block, true))}"),
		at(e("local h = rex.block() return {type(h), tostring(h) == rex.block_id, h.id == rex.block_id, getmetatable(h), (pcall(pairs, h)), h == rex.block(), rawequal(h, rex.block()), h == rex.block(h), type(h.anything), h[1], h.title == h.title}"), inBlock),
		at(e("local h = rex.block() return {h:title{}, h:title(), {h:nosuch{}}, select(2, pcall(function() return h.title{} end)), select(2, pcall(h.close))}"), inBlock),
		at(e("return {rex.block('cat') == rex.block(), {rex.block('nolabel')}, {rex.block('block:nonexistent')}, {rex.block('block:00000000-0000-0000-0000-000000000000'):title{}}, rex.json.encode({b=rex.block()}), rex.session.describe_block{block_id=rex.block()} ~= nil}"), inBlock),
		at(e("local h = rex.block() return {h:event{type='paste', text=''}, h:event{type='paste', payload={text=''}}, select(2, pcall(h.event, h, 5)), select(2, pcall(h.event, h, {})), select(2, pcall(h.close, h, 5)), {h:close{keep_last=true}}}"), inBlock),
		// rex.session and rex.client forward any name, raising for a
		// method the server lacks, with a near name of theirs
		e("local out = {} for _, n in ipairs{'lsit_blocks', 'hepl', 'vie', 'viewxx', 'attach_x', 'detahc', 'lxsx_bxocks', 'View_', 'creat', 'zz'} do out[#out+1] = select(2, pcall(rex.session[n], {})) end return out"),
		e("return {rex.session[1], rawget(rex.session, 'view') == nil, rex.session.view == rex.session.view, rawget(rex.session, 'view') ~= nil, #rex.session.list{}.sessions}"),
		e("return {rex.client.list{}}"),
		e("local id = 'client:00000000-0000-0000-0000-000000000000' local out = {} for _, n in ipairs{'lsit', 'inspct', 'perfrom', 'set_lable', 'undo_clse', 'keymapp', 'queeu'} do out[#out+1] = select(2, pcall(rex.client[n], {client_id=id})) end return {out, type(rex.client.queue), #rex.client.list{client_id=id}.clients}"),
		// layouts and JSON
		e("return rex.layout.block{flavor='com.superlogical.terminal.shell', options={command={'htop'}}}"),
		e("return rex.layout.horizontal(0.5, rex.layout.block{flavor='a'}, rex.layout.block{flavor='b'})"),
		e("return rex.layout.vertical(0.25, rex.layout.block{flavor='a'}, rex.layout.block{})"),
		e("return rex.layout.block()"), e("return rex.layout.horizontal()"),
		e("return rex.json.encode({ name = 'work', panes = { 1, 2 } })"),
		e("return rex.json.encode({ b = 1, a = {x=true} }, {indent=true})"),
		e("return {rex.json.encode({}), rex.json.encode(nil), rex.json.encode('s'), rex.json.encode(1.5), rex.json.encode(true)}"),
		e("return {rex.json.encode({1, nil, 3}), rex.json.encode({1, x=2}), rex.json.encode({['<a>']='&'})}"),
		e("return {ok=rex.json.encode(function() end) == nil}"),
		e("local t = {} t.t = t return {ok=rex.json.encode(t) == nil}"),
		e("return {ok=rex.json.encode(0/0) == nil, k=rex.json.encode({[true]=1}) == nil}"),
		e(`return {rex.json.decode('{"a":[1,null,3],"b":null,"c":1e3}')}`),
		e("return {ok=rex.json.decode('bad') == nil, n=rex.json.decode(5) == nil, e=rex.json.decode('[1] x') == nil}"),
		e("return {rex.json.decode('null')}"), e("return {x=rex.json.decode('12345678901234567890')}"),
		e("local v = rex.json.decode('[]') return {type(v), rex.json.encode(v)}"),
		// rex.json.encode's key order, numbers, escaping and errors, and a
		// result nested too deep to print (#254)
		lua("json"), lua("time"), lua("lock"), fsCase(), lua("text"), e("local d = {} local c = d for i = 1, 10000 do c[1] = {} c = c[1] end return d"),
		// programs
		e("return rex.exec" + argv("print", "hi\n")),
		e("return rex.exec" + argv("print", "out\n", "eprint", "err\n", "exit", "3")),
		e("local r, err = rex.exec{'nosuchprogramxyz'} return {r=r, failed=err ~= nil}"),
		e("local r, err = rex.exec{'/nonexistent/prog'} return {r=r, failed=err ~= nil}"),
		e("return rex.exec(" + argv("term") + ")"),
		e("return rex.exec(" + argv("sleep", "5") + ", {timeout=0.3})"),
		e("return rex.exec(" + argv("cat") + ", {stdin='abc'})"),
		e("return rex.exec(" + argv("pwd") + ", {cwd=" + strconv.Quote(testWork) + "})"),
		e("return rex.exec(" + argv("printenv", "FOO", "print", "-", "printenv", "HOME") + ", {env={FOO='bar', HOME=false}})"),
		e("return rex.exec(" + argv("printenv", "FOO") + ", {env={FOO='x'}, clear_env=true})"),
		e("return rex.exec(" + argv("printenv", "HOME") + ", {clear_env=true})"),
		e("return rex.exec(" + argv("print", "a\n", "eprint", "b\n") + ", {stdout=false, stderr=false})"),
		e("return rex.exec(" + argv("print", "x") + ", {bogus=1})"),
		e("return {rex.exec({}) == nil, rex.exec() == nil, rex.exec('echo') == nil, rex.exec({'echo'}, 5) == nil}"),
		e("return {rex.exec({'echo'}, {cwd='/nonexistent'}) == nil, rex.exec({'echo'}, {timeout='x'}) == nil, rex.exec({'echo'}, {timeout=-1}) == nil, rex.exec({'echo'}, {stdin=5}) == nil}"),
		e("return rex.exec({" + strconv.Quote(standinBin) + ", 'print', 1, 'print', 2})"),
		e("local h = rex.exec.start(" + argv("print", "started\n", "sleep", "0.2", "print", "done\n") + ") return {pid=type(h.pid), r=h:running(), w=h:wait()}"),
		e("local h = rex.exec.start(" + argv("sleep", "5") + ") local a = {h:wait(0.2)} h:kill() local r = h:wait() return {a=a, r=r, running=h:running()}"),
		e("local h = rex.exec.start(" + argv("cat") + ", {stdin=true}) local w = {h:write('hello')} h:close_stdin() return {w=w, r=h:wait()}"),
		e("local h = rex.exec.start(" + argv("cat") + ") return {h:write('x') == nil}"),
		e("local got = {} local h = rex.exec.start(" + argv("print", "one\n") + ", {stdout=function(d) got[#got+1]=d end}) local r = h:wait() return {got=got, r=r}"),
		e("local h = rex.exec.start(" + argv("sleep", "5") + ") h:kill('SIGINT') return h:wait()"),
		e("local h = rex.exec.start(" + argv("sleep", "5") + ") h:kill(9) return h:wait()"),
		e("local h = rex.exec.start(" + argv("sleep", "5") + ") return {h:kill('SIGBOGUS') == nil}"),
		e("return {type(rex.exec), getmetatable(rex.exec) ~= nil, type(rex.exec.start), type(rex.exec.session)}"),
		e("local function why(...) return select(2, rex.exec.session(...)) end return {why('x'), why({}), why({n=1}), why({'echo', {}}), why({'echo'}, 5), why({'echo'}, {cwd=1}), why({'echo'}, {env=5}), why({'echo'}, {env={['A=B']='x'}}), why({'echo'}, {env={A=true}}), why({'echo'}, {timeout='x'}), why({'echo'}, {timeout=0}), why({'echo', 1}, {bogus=1, env={A=false, B=2}})}"),
		// rex.exec.session's interactive, max_bytes and block, from Rex 1.1.0-preview.2 (#346): each refused before there is a session to ask
		e("local function why(...) return select(2, rex.exec.session(...)) end return {why({'echo'}, {interactive=1}), why({'echo'}, {max_bytes='x'}), why({'echo'}, {max_bytes=0}), why({'echo'}, {max_bytes=1.5}), why({'echo'}, {block=5}), why({'echo'}, {block='x'}), why({'echo'}, {block={id=5}}), why({'echo'}, {block='block:garbage'}), why({'echo'}, {block='block:00000000-0000-0000-0000-000000000000', interactive=true, max_bytes=5})}"),
		// the wording of what Lua's calls refuse, from Rex 1.1.0-preview.2
		// (#344), which a script sees as a message
		e("local function why(f, ...) local ok, a, b = pcall(f, ...) if ok then return b end return a end return {why(rex.exec, {'nonexistent-prog-xyz'}), why(rex.exec, {}), why(rex.exec, 'ls'), why(rex.exec, {'ls'}, {timeout=0}), why(rex.json.decode, '{bad'), why(io.popen, 'ls'), why(os.execute, 'ls')}"),
		e("local function why(f, ...) local ok, a, b = pcall(f, ...) if ok then return b end return a end local h = rex.exec.start(" + argv("sleep", "5") + ") local r = why(h.kill, h, 'NOPE') h:kill() return r"),
		e("local function why(f, ...) local ok, a, b = pcall(f, ...) if ok then return b end return a end return {why(rex.sleep, -1), why(rex.after, -1, function() end), why(rex.every, 0, function() end)}"),
		{args: []string{"do", "-e", "rex.action{name='A-1', title='t', run=function() end} rex.action{title='t', run=function() end}"}, stderr: true},
		e("local function why(f, ...) local ok, a, b = pcall(f, ...) if ok then return b end return a end return {why(rex.ui.input, {}), select('#', rex.ui.input{title='x'}), {rex.ui.input{title='x'}}}"),
		e("rex.action{name='a1', title='t', run=function() return 1 end} return {select('#', rex.invoke('a1')), {rex.invoke('a1')}}"),
		{args: []string{"do", "-e", "for i = 1, 1025 do rex.every(100, function() end) end"}, stderr: true},
		// what a script's errors and warnings call it: the path as typed
		{args: []string{"do", "testdata/scripts/warns.lua"}, stderr: true},
		{args: []string{"do", "testdata/scripts/needs.lua"}},
		{args: []string{"do", "testdata/scripts/boom.lua"}, stderr: true},
		{args: []string{"do", "./testdata/scripts/boom.lua"}, stderr: true},
		{args: []string{"do", "../rex/testdata/scripts/boom.lua"}, stderr: true},
		// sleeping and timers
		e("rex.sleep(0.2) return 'slept'"),
		e("rex.sleep()"), e("rex.sleep(-1)"), e("rex.sleep('x')"),
		e("local n = 0 rex.every(0.1, function(ctx) n = n + 1 if n == 3 then rex.stop(7) end end)"),
		e("rex.after(0.1, function(ctx) print(rex.json.encode(ctx)) rex.stop() end)"),
		at(e("rex.after(0.1, function(ctx) print(rex.json.encode(ctx)) rex.stop() end)"), inBlock),
		e("local t = rex.after(0.1, function() print('fired') end) local c = {t:active()} t:cancel() return {c, t:active()}"),
		e("rex.after(0.2, function() print('after') end) print('top')"),
		e("rex.after(0.1, function() error('in timer') end) rex.after(0.3, function() print('still') rex.stop(0) end)"),
		{args: []string{"do", "--fail-fast", "-e", "rex.after(0.1, function() error('in timer') end) rex.after(0.3, function() print('still') end)"}},
		e("return {pcall(rex.every, 0, function() end)} == nil"),
		e("return {(pcall(rex.every, 0, function() end)), (pcall(rex.every, -1, function() end)), (pcall(rex.after, 1)), (pcall(rex.after, 'x', function() end))}"),
		{args: []string{"do", "--for", "300ms", "-e", "rex.every(0.1, function() end)"}},
		e("for i=1,1025 do rex.after(100, function() end) end"),
		e("pcall(function() for i=1,1025 do rex.after(100, function() end) end end) return 'survived'"),
		e("rex.after(0, function() rex.stop(5) end) return 'returned'"),
		// events
		at(e("return {rex.wait('block_closed', nil, 0.2)}"), inSession),
		at(e("return {rex.wait('x', 0.2)}"), inSession),
		at(e("return {(pcall(rex.wait)), (pcall(rex.wait, 'x', nil, 'y')), (pcall(rex.wait, 'x', nil, -1))}"), inSession),
		at(e("return {(pcall(rex.on)), (pcall(rex.on, 'x'))}"), inSession),
		at(e("rex.after(0, function() print((pcall(rex.on, 'x', function() end))) rex.stop() end)"), inSession),
		{args: []string{"do", "--for", "200ms", "-e", "rex.on('block_closed', function() end) rex.on('x', function() end)"}, env: inSession},
		{args: []string{"do", "--for", "200ms", "--all", "-e", "rex.on('block_closed', function() end)"}},
		{args: []string{"do", "--for", "200ms", "-e", "rex.on('block_closed', function() end)"}},
		{args: []string{"do", "--for", "1s", "-e", "rex.on('session_label_changed', function() end) return 'value'"}, env: inSession},
		{args: []string{"do", "-e", "local ev, ctx = rex.wait('session_label_changed', nil, 5) return {ev=ev, ctx=ctx}"}, env: inBlock, during: labelled("one")},
		{args: []string{"do", "-e", "local ev = rex.wait('session_label_changed', {label='two'}, 5) return ev.label"}, env: inBlock, during: labelled("two")},
		{args: []string{"do", "-e", "local ev = rex.wait('session_label_changed', function(ev, ctx) return ctx.session_id == rex.session_id end, 5) return ev.label"}, env: inBlock, during: labelled("three")},
		{args: []string{"do", "--for", "5s", "-e", "rex.on('session_label_changed', function(ctx, ev) print(rex.json.encode({ctx=ctx, ev=ev})) print(rex.session.view{}.label) rex.stop(4) end)"}, env: inBlock, during: labelled("four")},
		{args: []string{"do", "--for", "1s", "-e", "rex.on('session_label_changed', function(ctx, ev) error('handler boom') end)"}, env: inBlock, during: labelled("five")},
		{args: []string{"do", "--fail-fast", "--for", "5s", "-e", "rex.on('session_label_changed', function(ctx, ev) error('handler boom') end)"}, env: inBlock, during: labelled("six")},
		// a block's event: its ev, and its handlers, those of block_event last
		{args: []string{"do", "--for", "10s", "-e", "rex.on('block_event', function(ctx, ev) if ev.name == 'bell' then print('block_event', rex.json.encode({ctx=ctx, ev=ev})) rex.stop(0) end end) rex.on('com.superlogical.terminal.bell', function(ctx, ev) print('full') end) rex.on('terminal.bell', function() print('short') end)"}, env: inSession, during: belled},
		// what the configuration file does nothing with in a script
		e("rex.bind('ctrl+g', 'pane.zoom') rex.mode('x') rex.unbind('ctrl+g') return {rex.bindings(), rex.modes()}"),
		e("rex.bind('ctrl+g', 'pane.zoom') return {rex.unbind('ctrl+g'), rex.unbind('ctrl+h'), rex.unbind{'ctrl+g', 'ctrl+j'}}"),
		// the script's own actions
		e("return {rex.invoke('nosuch')}"),
		e("rex.action{name='hello', title='Hello', run=function(ctx, args) return {ctx=ctx, args=args} end} return {rex.invoke('hello', {a=1})}"),
		at(e("rex.action{name='hello', title='Hello', run=function(ctx, args) return {ctx=ctx, args=args} end} return {rex.invoke('hello', {a=1})}"), inBlock),
		e("rex.action{name='hello', title='Hello', run=function(ctx, args) error('bad') end} return {rex.invoke('hello')}"),
		e("rex.action{name='hello', title='Hello', run=function(ctx, args) return true end} return {rex.invoke('hello')}"),
		e("rex.action{name='hello', title='Hello', args={n='number'}, run=function(ctx, args) return args end} return {rex.invoke('hello', {n='x'}), rex.invoke('hello')}"),
		e("rex.action{name='Hello', title='Hello', run=function() end}"),
		e("rex.action{name='a.b', title='Hello', run=function() end}"),
		e("rex.action{name='ok', run=function() end}"), e("rex.action{name='ok', title='t'}"), e("rex.action{title='t', run=function() end}"),
		e("rex.action('x')"), e("rex.action{name='ok', title='t', run=function() end, bogus=1}"),
		e("rex.action{name='ok', title='t', run=function() end} rex.action{name='ok', title='t2', run=function() return 2 end} return rex.invoke('ok')"),
		e("rex.action{name='deep', title='t', run=function(ctx, a) return rex.invoke('deep') end} return {rex.invoke('deep')}"),
		e("rex.after(0, function() print((pcall(rex.action, {name='z', title='z', run=function() end}))) rex.stop() end)"),
		{args: []string{"do", "--origin", "palette", "-e", "rex.action{name='hello', title='Hello', run=function(ctx, args) return ctx end} return rex.invoke('hello')"}},
		// the configuration file's actions
		{args: []string{"config", "reload"}, files: map[string]string{"init.lua": string(actions)}, words: true},
		{args: []string{"config", "check", "<dir>/init.lua", "--json"}, words: true},
		{args: []string{"actions"}},
		{args: []string{"actions", "--json"}},
		{args: []string{"do", "hello", "name=bob"}},
		{args: []string{"do", "hello", "name=bob", "--json"}},
		{args: []string{"do", "hello"}},
		{args: []string{"do", "hello", "name=5"}},
		{args: []string{"do", "hello", "name=bob", "bogus=1"}},
		{args: []string{"do", "hello", "name=bob", "n=x"}},
		{args: []string{"do", "hello", "--args", `{"name":"b","n":1.5,"flag":true}`}},
		{args: []string{"do", "hello", "--args", `{"name":"b","n":"x"}`}},
		{args: []string{"do", "plain", "a=1", "b=x"}},
		{args: []string{"do", "fails"}}, {args: []string{"do", "fails0"}},
		{args: []string{"--timeout=1s", "do", "queue"}},
		{args: []string{"do", "queuefail"}},
		{args: []string{"do", "inv"}}, {args: []string{"do", "invbad"}},
		{args: []string{"do", "calls"}}, {args: []string{"do", "exec"}},
		{args: []string{"do", "schema", "a=1"}}, {args: []string{"do", "schema", "b=1"}},
		{args: []string{"do", "rets"}}, {args: []string{"do", "nothing"}}, {args: []string{"do", "where"}},
		{args: []string{"do", "--origin", "palette", "hello", "name=o"}},
		{args: []string{"do", "--origin", "key", "hello", "name=o"}},
		{args: []string{"do", "--origin", "api", "hello", "name=o"}},
		{args: []string{"do", "hello", "name=inblock"}, env: inBlock},
		{args: []string{"do", "-s", "w", "hello", "name=insession"}},
		{args: []string{"do", "calls"}, env: inBlock},
		{args: []string{"do", "nosuch"}},
		{args: []string{"--timeout=1s", "do", "pane.zoom"}},
		{args: []string{"do", "com.superlogical.terminal.title"}, env: inBlock},
		{args: []string{"do", "com.superlogical.terminal.reset"}, env: inBlock},
		{args: []string{"do", "com.superlogical.terminal.reset", "x=1"}, env: inBlock},
		at(e("return {rex.invoke('hello', {name='fromscript'})}"), inBlock),
		e("return {rex.invoke('fails')}"),
		e("return {rex.invoke('hello', {name=1})}", "--json"),
		{args: []string{"do", "<dir>/init.lua", "--action", "plain", "z=1"}, words: true},
		{args: []string{"do", "<dir>/init.lua", "--action", "nope"}, words: true},
		{args: []string{"do", "<dir>/init.lua", "--action", "hello", "name=q"}, env: inBlock, words: true},
		{args: []string{"do", "<dir>/init.lua", "--action", "where"}, words: true},
		{args: []string{"do", "<dir>/init.lua"}, words: true},
		// the client that performs a client's action: -C's or REX_CLIENT's,
		// found before anything runs, else the only app, and with two none;
		// last, as the second app stays
		at(e("print('ran')"), noSuchClient),
		{args: []string{"--timeout=1s", "do", "-e", "print(pcall(rex.client.queue, 'pane.zoom'))"}, before: anotherApp},
		// an invoked action's queued client actions are performed, not
		// dropped: here they fail, as no client is targeted
		{args: []string{"--timeout=1s", "do", "-e", "rex.action{name='q', title='Q', run=function() rex.client.queue('pane.zoom') print('after queue') return 5 end} print(rex.invoke('q'))"}},
		{args: []string{"--timeout=1s", "do", "-e", "print(rex.invoke('queue'))"}},
		// rex.block's options, from Rex 1.0.2 (#245): a label in a named
		// session, a full ID in any session, whose handle's session calls
		// take, a type's methods, and what it refuses; last, as a second
		// session changes where the cases above run
		{args: []string{"ls"}, setup: func(t *testing.T, c *Client) {
			s, b := catSession(t, c, "build")
			must(t, c, "session.attach", map[string]any{"session_id": s}, nil)
			must(t, c, "session.set_block_label", map[string]any{"session_id": s, "block_id": b, "label": "tests"}, nil)
		}},
		at(e("local h = rex.block('tests', {session='build'}) return {h, rex.block(h.id) == h, rex.block(h.id, {session='build'}) == h, rex.block('tests', {session=h}) == h, rex.block(nil, {session='build'}) == h, rex.block(nil, {session=rex.block()}) == rex.block(), {rex.block('tests')}, {rex.block(h.id, {session=rex.session_id})}}"), inBlock),
		at(e("local h = rex.block(rex.block('tests', {session='build'}).id) return {select(2, rex.session.describe_block{block_id=h}), select(2, rex.block.call('com.superlogical.terminal', 'title', {block_id=h})), select(2, rex.session.describe_block{block_id=h.id})}"), inBlock),
		at(e("local h = rex.block(nil, 'x.y') return {select(2, h:title{}), select(2, rex.block(h):title{}), rex.block(h, 'com.superlogical.terminal'):title{}, rex.block(nil, ''):title{}, rex.block(nil, {type='com.superlogical.terminal'}):title{}}"), inBlock),
		at(e("local out = {} for _, o in ipairs{5, true, {bogus=1}, {[1]='x'}, {session=5}, {session=true}, {session={}}, {session=''}, {session=io.stdout}, {type=5}, {type=''}} do out[#out+1] = select(2, pcall(rex.block, 'tests', o)) end return {out, select(2, pcall(rex.block, rex.block(), {session='build'})), {rex.block('tests', {session='nosuch'})}, {rex.block('tests', {session='block:00000000-0000-0000-0000-000000000000'})}}"), inBlock),
		e("return {rex.block('tests', {session='build'}), rex.block(nil, {session='build'}), {rex.block('tests', {session='nosuch'})}}"),
	}
}

// noServerDoCases are rex do's where no server listens.
var noServerDoCases = []cliCase{
	{args: []string{"do", "-e", "return 1"}},
	{args: []string{"do", "hello"}},
	{args: []string{"do"}},
	{args: []string{"do", "nosuch.lua"}},
}
