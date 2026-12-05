local f1 = function() return false end
local f2 = function() return true end
rex.bind("cmd+e", f1)
rex.bind("cmd+e", f2)
print("count", #rex.bindings{ key = "cmd+e" })
for _, b in ipairs(rex.bindings()) do print(b.key, b.fn == f1, b.fn == f2, b.source) end
print("unbind f1", rex.unbind("cmd+e", f1))
print("after", #rex.bindings())
rex.bind("ctrl+b>x", f1)
print("unbind seq", rex.unbind("ctrl+b>x"))
rex.bind("cmd+r", f1)
print("unbind key", rex.unbind("cmd+r"))
