local N = (rex.args or {}).n or 1
local co = coroutine.create(function() for i = 1, 20000 * N do coroutine.yield(i) end end)
for i = 1, 20000 * N do coroutine.resume(co) end
