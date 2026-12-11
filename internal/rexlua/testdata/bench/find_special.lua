local N = (rex.args or {}).n or 1
local s = string.rep("abcdefghij", 10) .. "needle42"
for i = 1, 10000 * N do string.find(s, "n%a+%d+") end
