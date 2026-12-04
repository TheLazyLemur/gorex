-- Runs whereprobe where a script runs Lua: at its top level, and in a
-- timer once that has run.
local probe = require("whereprobe")
local loaded = probe()
rex.after(0, function()
  print(loaded)
  print(probe())
  rex.stop(0)
end)
