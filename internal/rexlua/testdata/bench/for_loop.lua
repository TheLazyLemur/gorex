local N = (rex.args or {}).n or 1
local s = 0
for i = 1, 200000 * N do s = s + i end
