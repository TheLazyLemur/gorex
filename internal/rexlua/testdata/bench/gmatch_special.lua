local N = (rex.args or {}).n or 1
local s = string.rep("ab,", 20)
for i = 1, 5000 * N do for _ in string.gmatch(s, "[^,]+") do end end
