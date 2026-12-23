-- Block plugins: entries that are right, then those with a mistake, each left out with a warning.
rex.plugin{ name = "ok", command = { "/bin/sleep", "100" } }
rex.plugin{ name = "ok", command = { "/bin/sleep", "100" } }
rex.plugin("x")
rex.plugin()
rex.plugin{ command = { "/bin/sleep" } }
rex.plugin{ name = 3, command = { "/bin/sleep" } }
rex.plugin{ name = "", command = { "/bin/sleep" } }
rex.plugin{ name = "a.b-c_d9", command = { "/bin/sleep" } }
rex.plugin{ name = "-a", command = { "/bin/sleep" } }
rex.plugin{ name = string.rep("a", 65), command = { "/bin/sleep" } }
rex.plugin{ name = string.rep("a", 64), command = { "/bin/sleep" } }
rex.plugin{ name = "n1" }
rex.plugin{ name = "n2", command = { "/bin/sleep" }, module = "x" }
rex.plugin{ name = "n3", command = "/bin/sleep" }
rex.plugin{ name = "n4", command = {} }
rex.plugin{ name = "n5", command = { 3 } }
rex.plugin{ name = "n6", command = { "" } }
rex.plugin{ name = "n7", command = { "sleep" } }
rex.plugin{ name = "n8", command = { "~/x" } }
rex.plugin{ name = "n9", command = { "./x" } }
rex.plugin{ name = "n10", command = { "/nonexistent/x" } }
rex.plugin{ name = "n11", command = { "/bin/sleep", x = 1 } }
rex.plugin{ name = "n12", command = { "/bin/sleep", 5 } }
rex.plugin{ name = "n13", command = { "/bin" } }
rex.plugin{ name = "n14", command = { "/etc/hosts" } }
rex.plugin{ name = "m1", module = "a/b" }
rex.plugin{ name = "m2", module = "nope" }
rex.plugin{ name = "m3", module = 3 }
rex.plugin{ name = "m4", module = "" }
rex.plugin{ name = "m5", module = "badmodule" }
rex.plugin{ name = "m6", module = "keys" }
rex.plugin{ name = "m7", module = "a..b" }
rex.plugin{ name = "e1", command = { "/bin/sleep" }, env = "x" }
rex.plugin{ name = "e2", command = { "/bin/sleep" }, env = { A = 1 } }
rex.plugin{ name = "e3", command = { "/bin/sleep" }, env = { "A" } }
rex.plugin{ name = "e4", command = { "/bin/sleep" }, env = { ["A=B"] = "x" } }
rex.plugin{ name = "e5", command = { "/bin/sleep" }, env = { ["1A"] = "x" } }
rex.plugin{ name = "e6", command = { "/bin/sleep" }, env = { REX_SERVER = "x" } }
rex.plugin{ name = "e7", command = { "/bin/sleep" }, env = { REX_PLUGIN_PIPES = "x" } }
rex.plugin{ name = "e8", command = { "/bin/sleep" }, env = {} }
rex.plugin{ name = "e9", command = { "/bin/sleep" }, env = { A = "x\0y" } }
rex.plugin{ name = "s1", command = { "/bin/sleep" }, settings = "x" }
rex.plugin{ name = "s2", command = { "/bin/sleep" }, settings = { a = print } }
rex.plugin{ name = "s3", command = { "/bin/sleep" }, settings = { a = 0/0 } }
rex.plugin{ name = "s4", command = { "/bin/sleep" }, settings = { 1, 2 } }
rex.plugin{ name = "s5", command = { "/bin/sleep" }, settings = { a = { 1, x = 2 } } }
rex.plugin{ name = "s6", command = { "/bin/sleep" }, settings = { a = { b = { print } } } }
rex.plugin{ name = "s7", command = { "/bin/sleep" }, settings = { a = rex.json.null, SECRET = "hunter2" } }
rex.plugin{ name = "s9", command = { "/bin/sleep" }, settings = {} }
rex.plugin{ name = "d1", command = { "/bin/sleep" }, enabled = false }
rex.plugin{ name = "d2", command = { "/bin/sleep" }, enabled = "no" }
rex.plugin{ name = "u1", command = { "/bin/sleep" }, args = {}, cwd = "x" }
rex.plugin{ name = "u2", command = { "/bin/sleep" }, [1] = "x" }
rex.plugin{ name = "a\nb", command = { "/bin/sleep" } }
rex.plugin{ name = "x1", command = { "/bin/sleep" } }
local t = {}; t.t = t
rex.plugin{ name = "o1", zeta = 1, args = {}, command = 3 }
rex.plugin{ name = "o2", command = 3, env = 4, settings = 5, enabled = 6 }
rex.plugin{ name = "o3", command = { "/bin/sleep" }, env = 4, settings = 5, enabled = 6 }
rex.plugin{ name = "o4", command = { "/bin/sleep" }, settings = 5, enabled = 6 }
rex.plugin{ zeta = 1 }
rex.plugin{ name = "Bad", zeta = 1 }
rex.plugin{ name = "o5", command = { "/bin/sleep", nil, "x" } }
rex.plugin{ name = "o6", command = { "/bin/sleep" }, env = { ["é"] = "x" } }
rex.plugin{ name = "o7", command = { "/bin/sleep" }, env = { [""] = "x" } }
rex.plugin{ name = "o8", command = { "/bin/sleep\0x" } }
rex.plugin{ name = "o9", command = { "/bin/sleep", "a\0x" } }
rex.plugin{ name = "o10", command = { "/bin/../bin//sleep" } }
rex.plugin{ name = "o11", command = {{}} }
rex.plugin{ name = "o14", module = "m od" }
rex.plugin{ name = "o15", module = "mod.", enabled = false }
rex.plugin{ name = "o17", module = "syntax" }
rex.plugin{ name = "o19", command = { "/bin/sleep" }, settings = { [true] = 2 } }
rex.plugin{ name = "o1", command = { "/bin/sleep" } }
rex.plugin{ name = "o20", command = { "/bin/sleep" }, ["a\nb"] = 1 }
rex.plugin{ name = "o22", command = { "~user/x" } }
rex.plugin{ name = "s8", command = { "/bin/sleep" }, settings = t }
-- Modules by package.path, and what a module's text may be.
local here = string.match(package.path, "([^;]*)%?%.lua")
package.path = here .. "pluginmods/?.lua"
for _, m in ipairs { "gotox", "manylocals", "shebang", "fine" } do rex.plugin{ name = "m-" .. m, module = m } end
package.path = here .. "?/gotox.lua;" .. here .. "?.lua"
rex.plugin{ name = "m-dir", module = "pluginmods" }
rex.plugin{ name = "both", command = false, module = false }
rex.plugin{ name = "Bad", command = { "/bin/sleep" } }
for i, path in ipairs { "?.lua;;/nowhere/?.lua", ";/nowhere/?.lua;" .. here .. "?.lua", 5, "", here .. "keys.lua", here .. "ke?.lua" } do
  package.path = path
  rex.plugin{ name = "path" .. i, module = i == 6 and "ys" or "keys" }
end
package.path = nil
rex.plugin{ name = "nopath", module = "keys" }
package = nil
rex.plugin{ name = "nopackage", module = "keys" }
rex.plugin{ name = "last", command = { "/bin/sleep" } }
