local N = (rex.args or {}).n or 1
local s = string.rep("abcdefghij", 10) .. "needle"
for i = 1, 50000 * N do string.find(s, "needle", 1, true) end
