-- rex.exec.session while the file loads, which has no session and makes
-- no calls: each failure is a warning too.
print(rex.exec.session({ "echo", "hi" }))
print(rex.exec.session("echo"))
