local N = (rex.args or {}).n or 1
local text = [[{"name":"rex","list":[1,2,3,4,5],"nested":{"a":true,"b":"text","c":1.5}}]]
for i = 1, 5000 * N do rex.json.decode(text) end
