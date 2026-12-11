local N = (rex.args or {}).n or 1
for i = 1, 2000 * N do rex.call("session.list") end
