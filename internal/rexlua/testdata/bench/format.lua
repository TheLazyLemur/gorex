local N = (rex.args or {}).n or 1
for i = 1, 10000 * N do string.format("%d:%s:%.2f", i, "x", i / 3) end
