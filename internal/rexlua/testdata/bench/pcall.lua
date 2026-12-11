local N = (rex.args or {}).n or 1
local function f(x) return x + 1 end
for i = 1, 100000 * N do pcall(f, i) end
