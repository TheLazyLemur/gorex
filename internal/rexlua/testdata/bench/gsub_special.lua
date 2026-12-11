local N = (rex.args or {}).n or 1
local s = string.rep("ab,", 20)
for i = 1, 5000 * N do string.gsub(s, "(%a+),", "%1;") end
