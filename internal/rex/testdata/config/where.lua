-- Runs whereprobe, which whereSteps puts before it as probe, where a
-- configuration file runs Lua: while it loads, in an action, and in a
-- function bound to a key.
local loaded = probe()
rex.action{ name = "where_load", title = "Where Load", run = function() return loaded end }
rex.action{ name = "where_action", title = "Where Action", run = function() return probe() end }
rex.bind("ctrl+w", function()
  rex.session.set_label{ label = probe() }
  return true
end)
