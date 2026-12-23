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
rex.action{ name = "execmax", title = "Exec max_bytes", run = function()
  return enc(rex.exec.session({ "sh", "-c", "echo 0123456789abcdef" }, { max_bytes = 8 }))
end }
rex.action{ name = "execinteractive", title = "Exec interactive", run = function()
  return enc(rex.exec.session({ "sh", "-c", "echo hi" }, { interactive = true }))
end }
rex.action{ name = "execblock", title = "Exec block", run = function(ctx)
  return enc(rex.exec.session({ "pwd" }, { block = ctx.block_id }))
end }
rex.action{ name = "execblocktable", title = "Exec block table", run = function(ctx)
  return enc(rex.exec.session({ "pwd" }, { block = { id = ctx.block_id } }))
end }
rex.action{ name = "execblockcwd", title = "Exec block and cwd", run = function(ctx)
  return enc(rex.exec.session({ "pwd" }, { block = ctx.block_id, cwd = "/" }))
end }
rex.action{ name = "execbadblock", title = "Exec bad block", run = function()
  local function why(o) return select(2, rex.exec.session({ "pwd" }, o)) end
  return enc(why{ block = 5 }, why{ block = {} }, why{ block = { id = 5 } }, why{ block = true }, why{ block = print },
    why{ block = "nolabel" }, why{ block = "" }, why{ block = "block:garbage" }, why{ block = "BLOCK:00000000" },
    why{ block = 5, cwd = 1 }, why{ block = 5, interactive = "x" }, why{ block = 5, max_bytes = "y" }, why{ block = 5, timeout = "z" },
    rex.exec.session({ "pwd" }, { block = "block:00000000-0000-0000-0000-000000000000" }),
    rex.exec.session({ "pwd" }, { block = "block:01a24600-0000-7000-8000-000000000001" }))
end }
rex.action{ name = "execbadopts", title = "Exec bad options", run = function()
  local function why(o) return select(2, rex.exec.session({ "pwd" }, o)) end
  return enc(why{ interactive = "x" }, why{ interactive = 1 }, why{ interactive = {} }, why{ max_bytes = "x" }, why{ max_bytes = "8" },
    why{ max_bytes = 0 }, why{ max_bytes = -1 }, why{ max_bytes = 1.5 }, why{ max_bytes = 2^31 }, why{ max_bytes = 1e100 },
    why{ max_bytes = 0/0 }, why{ max_bytes = math.huge }, why{ interactive = "x", max_bytes = "y" },
    why{ interactive = "x", timeout = "z" }, why{ max_bytes = "y", timeout = "z" }, why{ env = 5, interactive = "x" })
end }
rex.action{ name = "execmaxcuts", title = "Exec max_bytes cuts", run = function()
  local function go(out, n) return rex.exec.session({ "sh", "-c", "printf '" .. out .. "'" }, { max_bytes = n }) end
  return enc(go("01234567", 8), go("012345678", 8), go("abc", 1), go("ab   cd", 4), go("ab\\n\\n\\ncd", 4),
    go("\\303\\251\\303\\251\\303\\251", 3), go("a\\360\\237\\230\\200b", 3), go("hi", 983040), go("hi", 983041),
    go("hi", 2^31 - 1), go("hi", 2^20), go("hi", 1.0))
end }
rex.action{ name = "execinteractivefalse", title = "Exec interactive false", run = function()
  return enc(rex.exec.session({ "sh", "-c", "echo hi" }, { interactive = false }))
end }
