local N = (rex.args or {}).n or 1
for i = 1, 30000 * N do local s = "a" .. i .. "b" .. i end
