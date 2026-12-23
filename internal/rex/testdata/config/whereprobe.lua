-- A function that tries each function of the rex table as Rex's "Where
-- Each Function Works" table lists them, with good arguments, and reports
-- each in three letters: its type; how the call ended, + returned, -
-- raised, . not called; and the type of what it returned first. Names in
-- skip are not called. It uses nothing a client's scripts lack.
local letters = { ["nil"] = "_", number = "d", boolean = "b" }
local function letter(v)
  return letters[type(v)] or type(v):sub(1, 1)
end

local function get(path)
  local v = rex
  for part in path:gmatch("[^.]+") do
    if type(v) ~= "table" then
      return nil
    end
    v = v[part]
  end
  return v
end

local function cancelled(f)
  local t = f(60, function() end)
  t:cancel()
  return t
end

local calls = {
  { "bind", function(f) return f("ctrl+f12", "pane.zoom") end },
  { "unbind", function(f) return f("ctrl+f11") end },
  { "mode", function(f) return f("probe") end },
  { "bindings", function(f) return f() end },
  { "modes", function(f) return f() end },
  { "action", function(f) return f{ name = "probe_action", title = "Probe", run = function() end } end },
  { "on", function(f) return f("probe_event", function() end) end },
  { "call", function(f) return f("session.list") end },
  { "session.view", function(f) return f{} end },
  { "session.list_blocks", function(f) return f{} end },
  { "block", function(f) return f("block:00000000-0000-0000-0000-000000000000") end },
  { "block.call", function(f) return f("com.superlogical.terminal", "title", {}) end },
  { "invoke", function(f) return f("probe_none") end },
  { "client.queue", function(f) return f("client.mode.exit_all") end },
  { "exec", function(f) return f{ "true" } end },
  { "exec.start", function(f) return f{ "true" }:wait() end },
  { "exec.login_path", function(f) return f() end },
  { "layout.block", function(f) return f{ flavor = "com.superlogical.terminal.shell" } end },
  { "fs.exists", function(f) return f("/") end },
  { "json.encode", function(f) return f{ 1 } end },
  { "json.decode", function(f) return f("[1]") end },
  { "text.width", function(f) return f("probe") end },
  { "log", function(f) return f("probe") end },
  { "time.now", function(f) return f() end },
  { "time.format", function(f) return f(0) end },
  { "lock", function(f) return f("probe") end },
  { "sleep", function(f) return f(0.01) end },
  { "time_left", function(f) return f() end },
  { "wait", function(f) return f("probe_event", nil, 0.01) end },
  { "stop" },
  { "after", cancelled },
  { "every", cancelled },
  { "args" },
  { "session_id" },
  { "block_id" },
  { "ui.input", function(f) return f{ title = "probe" } end },
}

return function(skip)
  skip = skip or {}
  local out = {}
  for _, c in ipairs(calls) do
    local f = get(c[1])
    local code = letter(f) .. "._"
    if f ~= nil and c[2] ~= nil and not skip[c[1]] then
      local ok, r = pcall(c[2], f)
      code = letter(f) .. (ok and "+" or "-") .. (ok and letter(r) or "_")
    end
    out[#out + 1] = code
  end
  return table.concat(out)
end
