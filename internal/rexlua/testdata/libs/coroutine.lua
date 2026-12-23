-- What a coroutine's yield gives when it is resumed with fewer values, as
-- many or more than the call takes. A table is printed without its address
-- and an error without its directory.
local function add(name, ...)
  local t = { name }
  for i = 1, select("#", ...) do t[#t + 1] = tostring((select(i, ...))):gsub("^table: .*", "table"):gsub("^/.*/coroutine", "coroutine") end
  print(table.concat(t, " "))
end
local function run(name, f, ...)
  local co = coroutine.create(f)
  add(name .. " 1:", coroutine.resume(co))
  add(name .. " 2:", coroutine.resume(co, ...))
  add(name .. " 3:", coroutine.resume(co, ...))
end
for n = 0, 3 do
  local args = {} for i = 1, n do args[i] = i end
  local function go(name, f) run(name .. n, f, unpack(args)) end
  go("two", function() local a, b = coroutine.yield() return type(a), type(b), a == nil, b == nil end)
  go("one", function() local a = coroutine.yield() local b = "b" return a, b end)
  go("none", function() local x = "x" coroutine.yield() local y return x, y end)
  go("paren", function() return (coroutine.yield()) end)
  go("all", function() return coroutine.yield() end)
  go("select", function() return select("#", coroutine.yield()) end)
  go("table", function() local t = { coroutine.yield() } return #t end)
  go("tabletwo", function() local a, b = coroutine.yield() local t = { a, b } return next(t) end)
  go("nested", function() local function g() return coroutine.yield() end local a, b = g() return a, b, b == nil end)
  go("deeper", function() local function g() local a, b = coroutine.yield() return a, b end local a, b, c = g() return a, b, c, c == nil end)
  go("vararg", function(...) local a, b = coroutine.yield(...) return a, b, ... end)
  go("cond", function() local a, b = coroutine.yield() if b then return "true" end return "false" end)
  go("concat", function() local a, b = coroutine.yield() return "x" .. tostring(b) .. "y" end)
  go("upvalue", function() local a, b = coroutine.yield() local f = function() return b end return f(), f() == nil end)
  go("loop", function() local s = "" for i = 1, 2 do local a, b = coroutine.yield() s = s .. tostring(a) .. tostring(b) end return s end)
  go("table3", function() local t = { 9, coroutine.yield(), 8 } return #t, t[1], t[3] end)
  go("arg", function() return tostring(coroutine.yield() or "nothing") end)
  go("tailvararg", function(...) local function g(x, ...) return coroutine.yield(x, ...) end local a, b = g(7, 8, 9) return a, b, b == nil, ... end)
  go("tailtwice", function() local function h(...) return coroutine.yield(...) end local function g(...) return h(...) end local a, b = g(7) return a, b, b == nil end)
  go("tailbody", function() local a, b = coroutine.yield() return coroutine.yield(a, b) end)
  go("callmeta", function() local t = setmetatable({}, { __call = coroutine.yield }) local a, b = t(5) return a, b, b == nil end)
  go("tailcallmeta", function() local t = setmetatable({}, { __call = coroutine.yield }) local function g() return t(5) end local a, b = g() return a, b, b == nil end)
  go("middle", function() local function f(...) return select("#", ...), ... end return f(1, coroutine.yield(), 2) end)
  go("inner", function()
    local co = coroutine.wrap(function() local a, b = coroutine.yield("in") return a, b, b == nil end)
    local a, b = co() local c, d = coroutine.yield(a) return a, b, d == nil, co(c)
  end)
  go("iterator", function() for a, b in function() local a, b = coroutine.yield() return b end do return a end return "none" end)
  go("index", function() return setmetatable({}, { __index = function() local a, b = coroutine.yield() return b end }).x end)
  go("guarded", function() return pcall(function() local a, b = coroutine.yield() return a, b end) end)
end
local w = coroutine.wrap(function() local a, b = coroutine.yield() return a, b, b == nil end)
w() add("wrap", w(1))
