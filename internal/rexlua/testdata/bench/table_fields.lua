local N = (rex.args or {}).n or 1
local t = {name = 0, [1] = 0, [1.5] = 0}
for i = 1, 100000 * N do
  t.name = t.name + 1
  t[1] = t[1] + 1
  t[1.5] = t[1.5] + 1
end
