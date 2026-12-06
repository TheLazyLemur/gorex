-- Actions that call other servers of their client's, for
-- TestDifferentialServers. Each returns what it saw, as type:value.
local function enc(...)
  local out = {}
  for i = 1, select("#", ...) do
    local v = select(i, ...)
    out[i] = type(v) == "table" and rex.json.encode(v) or type(v) .. ":" .. tostring(v)
  end
  return table.concat(out, " ")
end

rex.action{ name = "context", title = "Context", run = function(ctx)
  return enc(ctx.server, ctx.session_id, ctx.block_id)
end }
rex.action{ name = "list", title = "List", run = function() return enc(rex.call("session.list", {})) end }
rex.action{ name = "focus", title = "Focus", run = function()
  return enc(rex.session.focus_direction{ direction = "right" })
end }
rex.action{ name = "block", title = "Block", run = function()
  return enc(rex.block.call("com.superlogical.terminal", "title"))
end }
rex.action{ name = "handle", title = "Handle", run = function()
  local ok, s = pcall(rex.server, "other")
  if not ok then return enc(ok, s) end
  local keys = {}
  for k in pairs(s) do keys[#keys + 1] = k end
  table.sort(keys)
  return enc(ok, table.concat(keys, ","), s.call("session.list", {})) .. " " .. type((s.session.view{}))
end }
rex.action{ name = "blockhandle", title = "Block handle", run = function()
  local b = rex.server("other").block
  local h = b("block:00000000-0000-0000-0000-000000000000")
  return enc(type(b), type(b.call), pcall(b), select(2, pcall(b, 5)), {b("nolabel")}, tostring(h), {h:title{}}, h == rex.block(h), tostring(b("block:0000000A-0000-0000-0000-000000000000")))
end }
rex.action{ name = "unlisted", title = "Unlisted", run = function() return enc(pcall(rex.server, "nope")) end }
rex.action{ name = "names", title = "Names", run = function() return enc(rex.servers()) end }
rex.action{ name = "here", title = "Here", run = function() return enc(#rex.call("session.list", {}).sessions) end }
rex.action{ name = "exec", title = "Exec", run = function()
  return enc(rex.exec.session({ "sh", "-c", "printf 'a  b\\n\\n'; echo $FOO-$ZZ-$N; exit 3" },
    { env = { FOO = "bar", ZZ = false, N = 3 }, cwd = "/" }))
end }
rex.action{ name = "exectimeout", title = "Exec timeout", run = function()
  return enc(rex.exec.session({ "sh", "-c", "echo started; sleep 5" }, { timeout = 0.5 }))
end }
