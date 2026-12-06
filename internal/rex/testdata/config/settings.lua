-- rex.set's checks: settings this version of Rex does not know, values
-- of the wrong kind, rules set as one table, a rule that never was
-- removed, and a setting made twice.
rex.set("font.size", 14)
rex.set("resume", true)
rex.set("resume..defaults", true)
rex.set("resume.trust.", { command = { "e" } })
rex.set("resume.trust", { s1 = { command = { "s1" } }, codex = false })
rex.set("resume.trust", { s2 = { command = { "s2" } }, z = 5 })
rex.set("resume.trust", { ["x.y"] = { command = { "x" } } })
rex.set("resume.trust", { 1, 2 })
rex.set("resume.trust", 5)
rex.set("resume.trust.a", "str")
rex.set("resume.trust.b", true)
rex.set("resume.trust.l", { "a" })
rex.set("resume.trust.f", false)
rex.set("resume.defaults", "x")
rex.set("resume.defaults", { 1 })
rex.set("resume.defaults", false)
rex.set("resume.defaults", true)
rex.set("theme", nil)
rex.set("theme", print)
rex.set("theme", 0 / 0)
local t = {}
t.t = t
rex.set("theme", t)
rex.set("theme", { [true] = 1 })
rex.set(1, 2)
rex.set()
