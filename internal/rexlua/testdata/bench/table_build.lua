local N = (rex.args or {}).n or 1
for i = 1, 20000 * N do
  local t = {}
  t.a = i; t.b = i; t.c = i
  for j = 1, 8 do t[j] = j end
end
