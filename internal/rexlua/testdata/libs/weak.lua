-- Weak tables (__mode, as Rex has it), each line a probe whose result is printed, as Rex 1.1.0-preview.3 printed it.
local function show(...) local n = select("#", ...) local t = {} for i = 1, n do local v = select(i, ...) t[#t+1] = type(v) == "string" and string.format("%q", v) or tostring(v) end return table.concat(t, ", ") end
local function p(name, f, ...) local r = {pcall(f, ...)} if r[1] then print(name .. " -> " .. show(unpack(r, 2, table.maxn(r)))) else print(name .. " !! " .. (tostring(r[2]):gsub("^[^:]*:%d+: ", ""))) end end
local function count(t) local n = 0 for _ in pairs(t) do n = n + 1 end return n end
local function keys(t) local o = {} for k in pairs(t) do o[#o+1] = type(k) == "string" and k or type(k) end return table.concat(o, " ") end
local function fill(mode)
  local t = setmetatable({}, {__mode = mode})
  local keep = {}
  t[{}] = {}; t[keep] = 1; t.a = {}; t[1] = "s"; t[2] = 3; t.x = keep; t[{}] = "str"; t.y = function() end; t.z = true
  t[coroutine.create(function() end)] = 0; t.co = coroutine.create(function() end)
  return t, keep
end
for _, mode in ipairs({"k", "v", "kv", "vk", "", "x"}) do
  p("mode " .. mode, function()
    local t, keep = fill(mode)
    collectgarbage()
    return count(t), #t, t.a ~= nil, t.y ~= nil, t.co ~= nil, t.x == keep, t[keep], t[1], t[2], t.z
  end)
end
p("cache", function()
  local cache = setmetatable({}, {__mode = "v"})
  local held = {}
  cache.held, cache.dropped, cache.name = held, {}, "rex"
  collectgarbage()
  return cache.held == held, cache.dropped, cache.name, count(cache)
end)
p("buffers", function()
  local t = setmetatable({}, {__mode = "kv"})
  local keep = buffer.create(4)
  t[1] = buffer.create(4); t[keep] = buffer.create(2); t.k = keep; t[buffer.create(1)] = 1
  collectgarbage()
  return t[1], t[keep], t.k == keep, count(t)
end)
p("weak keys", function()
  local seen = setmetatable({}, {__mode = "k"})
  local a, b = {}, function() end
  seen[a], seen[b], seen[{}], seen[function() end] = 1, 2, 3, 4
  collectgarbage()
  return seen[a], seen[b], count(seen)
end)
p("order", function()
  local t = setmetatable({}, {__mode = "k"})
  t.b = 1; t[2] = "two"; t.a = 2; t[1] = "one"; t[3] = "three"; t.c = 3
  return keys(t)
end)
p("order kept", function()
  local t = {}
  t.b = 1; t[2] = "two"; t.a = 2; t[1] = "one"; t[3] = "three"; t.c = 3
  setmetatable(t, {__mode = "v"})
  return keys(t)
end)
p("existing entries", function()
  local t = {{}, {}, b = {}, c = "c"}
  setmetatable(t, {__mode = "v"})
  collectgarbage()
  return #t, t[1], t.b, t.c, count(t)
end)
p("strong again", function()
  local t = setmetatable({}, {__mode = "v"})
  t[1] = {}; t[2] = 2
  setmetatable(t, nil)
  collectgarbage()
  return type(t[1]), t[2], #t
end)
p("mode changed", function()
  local keep = {}
  local t = setmetatable({}, {__mode = "k"})
  t[keep] = {}; t.v = {}
  setmetatable(t, {__mode = "v"})
  collectgarbage()
  return t[keep], t.v, count(t)
end)
p("list", function()
  local l = setmetatable({5, 3, 4, 1}, {__mode = "v"})
  table.sort(l)
  local s = table.concat(l, ",")
  table.insert(l, 2, 9); table.insert(l, 7)
  local s2 = table.concat(l, ",")
  local r1, r2 = table.remove(l, 1), table.remove(l)
  local ip = {} for i, v in ipairs(l) do ip[#ip+1] = i .. "=" .. v end
  return s, s2, r1, r2, table.concat(l, ","), #l, table.maxn(l), table.concat(ip, " "), unpack(l)
end)
p("list sort desc", function()
  local l = setmetatable({"b", "c", "a"}, {__mode = "k"})
  table.sort(l, function(x, y) return x > y end)
  return table.concat(l, ",")
end)
p("length after", function()
  local w = setmetatable({}, {__mode = "v"})
  for i = 1, 10 do w[i] = {} end
  local keep = {}
  w[11] = keep
  local before = #w
  collectgarbage()
  local k, v = next(w)
  return before, #w, k, v == keep, count(w)
end)
p("raw", function()
  local w = setmetatable({}, {__mode = "v"})
  local keep = {}
  rawset(w, 1, keep); rawset(w, "s", {})
  collectgarbage()
  return rawget(w, 1) == keep, rawget(w, "s"), rawequal(rawset(w, "z", 1), w), w.z
end)
p("assign nil", function()
  local w = setmetatable({}, {__mode = "k"})
  local a = {}
  w[a] = 1; w.s = 2
  w[a] = nil; w.s = nil
  return w[a], w.s, next(w)
end)
p("next while clearing", function()
  local w = setmetatable({a = 1, b = 2, c = 3, [1] = 1}, {__mode = "k"})
  local n = 0
  for k in pairs(w) do w[k] = nil n = n + 1 end
  return n, next(w)
end)
p("next bad key", function()
  local w = setmetatable({a = 1}, {__mode = "k"})
  return next(w, "nope")
end)
p("next table key", function()
  local a = {}
  local w = setmetatable({}, {__mode = "k"})
  w[a] = 1; w.s = 2
  local k1 = next(w)
  return k1 == a, next(w, a)
end)
p("many", function()
  local w = setmetatable({}, {__mode = "k"})
  local kept = {}
  for i = 1, 100000 do local k = {} w[k] = i if i % 1000 == 0 then kept[#kept+1] = k end end
  collectgarbage()
  return count(w), w[kept[1]], w[kept[100]]
end)
p("mode set later", function()
  local a, b = {}, {}
  setmetatable(a, b)
  b.__mode = "k"
  local key = {}
  a[key] = 1
  key = {}
  a[key] = 2
  collectgarbage()
  return count(a), a[key]
end)
p("mode set later, list", function()
  local mt = {}
  local t = setmetatable({}, mt)
  mt.__mode = "v"
  table.insert(t, {}); table.insert(t, 1, {}); rawset(t, "x", {}); t.y = {}
  collectgarbage()
  return #t, t.x, t.y, count(t)
end)
p("mode set later, rawset", function()
  local mt = {}
  local t = setmetatable({}, mt)
  mt.__mode = "v"
  rawset(t, "x", {})
  collectgarbage()
  return t.x, count(t)
end)
p("mode removed later", function()
  local mt = {__mode = "v"}
  local t = setmetatable({}, mt)
  mt.__mode = nil
  t[1] = {}; t.x = {}
  collectgarbage()
  return type(t[1]), type(t.x), count(t)
end)
for _, mode in ipairs({"k", "v"}) do
  p("other half " .. mode, function()
    local t, w = setmetatable({}, {__mode = mode}), setmetatable({}, {__mode = "v"})
    do local o = {} if mode == "k" then t[{}] = o else t[o] = {} end w[1] = o end
    collectgarbage()
    return count(t), w[1]
  end)
end
p("chain", function()
  local t, w = setmetatable({}, {__mode = "k"}), setmetatable({}, {__mode = "v"})
  do local a, b, c = {}, {}, {} t[a] = b; t[b] = c; w[1] = a; w[2] = b; w[3] = c end
  collectgarbage()
  return count(t), w[1], w[2], w[3]
end)
p("collect while iterating", function()
  local t = setmetatable({}, {__mode = "v"})
  for i = 1, 5 do t["k" .. i] = {}; t[{}] = {} end
  t.z = 1
  local s = {}
  for k in pairs(t) do s[#s+1] = tostring(k); collectgarbage() end
  return table.concat(s, " ")
end)
