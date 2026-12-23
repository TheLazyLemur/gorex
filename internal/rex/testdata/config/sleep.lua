-- Actions that pause, for TestDifferentialSleep. An
-- error names its place from init.lua on, as each server's directory
-- differs.
local function why(ok, e)
  if ok then
    return "ok"
  end
  return (tostring(e):gsub("^.-init%.lua", "init.lua"))
end

rex.action{ name = "sleeper", title = "Sleeper", run = function() rex.sleep(1) return "sleeper" end }
rex.action{ name = "slowexec", title = "Slow Exec", run = function() rex.exec{ "sleep", "1" } return "slowexec" end }
rex.action{ name = "quick", title = "Quick", run = function() return "quick" end }

-- A lock and a program last while their action sleeps.
rex.action{ name = "kept", title = "Kept", run = function()
  local h = rex.exec.start{ "sleep", "0.6" }
  local lock = rex.lock("L")
  rex.sleep(0.5)
  return { program = h:wait().ok, lock = type(lock), again = type(rex.lock("L")) }
end }
rex.action{ name = "try", title = "Try", run = function()
  local lock, busy = rex.lock("L")
  return { lock = type(lock), busy = busy }
end }

-- What rex.sleep and rex.time_left give, and where rex.sleep cannot pause.
rex.action{ name = "invoked", title = "Invoked", run = function() rex.sleep(0) end }
rex.action{ name = "paused", title = "Paused", run = function()
  local before = math.floor(rex.time_left())
  local n = select("#", rex.sleep(1.1))
  local after = math.floor(rex.time_left())
  local co = coroutine.create(function() rex.sleep(0) end)
  local _, invoked = rex.invoke("invoked")
  return {
    before = before,
    after = after,
    returned = n,
    pcall = why(pcall(rex.sleep, 0)),
    coroutine = why(coroutine.resume(co)),
    invoked = why(invoked == nil, invoked),
    text = why(pcall(function() rex.sleep("x") end)),
    negative = why(pcall(function() rex.sleep(-1) end)),
    none = why(pcall(function() rex.sleep() end)),
  }
end }

-- Where Lua itself, and no function, calls the caller: a metamethod or a
-- for loop's iterator. rex.exec waits there without a pause.
rex.action{ name = "execwithin", title = "Exec Within", run = function()
  local got = {}
  local function call(name)
    return function()
      local r, err = rex.exec{ "echo", "hi" }
      got[#got + 1] = name .. " " .. tostring(r and r.stdout) .. tostring(err)
    end
  end
  local meta = {}
  for _, name in ipairs{ "index", "newindex", "add", "concat", "unm", "len", "eq", "lt", "call" } do
    meta["__" .. name] = call(name)
  end
  local t, u = setmetatable({}, meta), setmetatable({}, meta)
  t.x = t.x
  local _ = { t + 1, t .. "x", -t, #t, t == u, t < u, t() }
  for _ in call("iterator") do end
  return got
end }
rex.action{ name = "sleepindex", title = "Sleep Index", run = function() return setmetatable({}, { __index = function() rex.sleep(0) end }).x end }
rex.action{ name = "sleepiterator", title = "Sleep Iterator", run = function() for _ in function() rex.sleep(0) end do end end }
