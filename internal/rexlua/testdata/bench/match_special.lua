local N = (rex.args or {}).n or 1
local s = "key=value; other=thing"
for i = 1, 50000 * N do string.match(s, "(%w+)=(%w+)") end
