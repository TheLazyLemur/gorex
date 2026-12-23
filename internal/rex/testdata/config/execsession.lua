-- rex.exec.session while the file loads, which has no session and makes
-- no calls: each failure is a warning too.
print(rex.exec.session({ "echo", "hi" }))
print(rex.exec.session("echo"))
print(rex.exec.session({ "echo" }, { block = 5 }))
print(rex.exec.session({ "echo" }, { block = "x" }))
print(rex.exec.session({ "echo" }, { max_bytes = 0, interactive = "x" }))
print(rex.exec.session({ "echo" }, { interactive = true, max_bytes = 5 }))
print(rex.exec.session({ "echo" }, { block = "block:00000000-0000-0000-0000-000000000000" }))
