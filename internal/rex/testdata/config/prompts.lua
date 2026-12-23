-- Actions that ask with rex.ui, for TestDifferentialPrompts. Each returns
-- what rex.ui returned, each value as type:value; a string of words,
-- which says why in each server's own words, by its type alone.
local function enc(...)
  local out = {}
  for i = 1, select("#", ...) do
    local v = select(i, ...)
    if type(v) == "string" and v:find(" ") then
      out[i] = "string:<words>"
    elseif type(v) == "table" then
      out[i] = "table:" .. rex.json.encode(v)
    else
      out[i] = type(v) .. ":" .. tostring(v)
    end
  end
  return table.concat(out, " | ")
end

rex.action{ name = "ask", title = "Ask", run = function(ctx, args)
  return enc(rex.ui[args.fn](args.spec))
end }

rex.action{ name = "twice", title = "Ask Twice", run = function()
  return enc(rex.ui.input{ title = "one" }) .. " || " .. enc(rex.ui.input{ title = "two" })
end }

-- A helper of Lua's own may ask; pcall, a metamethod, an iterator,
-- rex.invoke and a coroutine of the action's own may not.
local function helper()
  local text, why = rex.ui.input{ title = "helper" }
  return text, why
end
rex.action{ name = "helped", title = "Helped", run = function() return enc(helper()) end }
rex.action{ name = "guarded", title = "Guarded", run = function() return enc(pcall(rex.ui.input, { title = "p" })) end }
rex.action{ name = "metamethod", title = "Metamethod", run = function()
  return setmetatable({}, { __index = function() return enc(rex.ui.input{ title = "m" }) end }).x
end }
rex.action{ name = "iterator", title = "Iterator", run = function()
  for got in function() return enc(rex.ui.input{ title = "i" }) end do return got end
end }
rex.action{ name = "invoked", title = "Invoked", run = function()
  return rex.invoke("ask", { fn = "input", spec = { title = "i" } })
end }
rex.action{ name = "own_coroutine", title = "Own Coroutine", run = function()
  local co = coroutine.create(function() local _, why = rex.ui.input{ title = "c" } return why end)
  return enc(coroutine.resume(co))
end }
rex.action{ name = "again", title = "Ask Again", run = function() return enc(rex.ui.input{ title = "again" }) end }
rex.action{ name = "plain", title = "Plain", run = function() return "plain" end }

-- rex.lock (#330): a lock lasts while its action waits for an answer, and
-- until the action ends; release frees it at once.
rex.action{ name = "locked", title = "Locked", run = function()
  local lock = rex.lock("L")
  local text = rex.ui.input{ title = "locked" }
  -- the work that ran meanwhile did not free it
  local again = rex.lock("L")
  return enc(type(lock), text, type(again))
end }
rex.action{ name = "released", title = "Released", run = function()
  rex.lock("L"):release()
  return enc(rex.ui.input{ title = "released" })
end }
rex.action{ name = "try", title = "Try", run = function()
  local lock, why = rex.lock("L")
  return enc(type(lock), why)
end }
