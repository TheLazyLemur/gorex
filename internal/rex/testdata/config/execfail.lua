-- rex.exec and rex.exec.start while the file loads, of programs that
-- never start: each failure is a warning too.
local _ = rex.exec({ "nosuchprogramxyz" })
local _ = rex.exec.start({ "nosuchprogramxyz" })
local _ = rex.exec("echo")
local _ = rex.exec({ "echo" }, { timeout = "x" })
