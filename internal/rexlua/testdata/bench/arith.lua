local N = (rex.args or {}).n or 1
local s = 0
for i = 1, 100000 * N do s = s + (i % 7) * 2 - math.floor(i / 3) end
