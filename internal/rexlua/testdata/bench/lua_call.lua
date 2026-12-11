local N = (rex.args or {}).n or 1
local function add(a, b) return a + b end
local s = 0
for i = 1, 50000 * N do s = add(s, i) end
