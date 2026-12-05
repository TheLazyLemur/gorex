-- What the rex table has while the configuration file loads.
print(type(rex), type(rex.on), type(rex.invoke), type(rex.call), type(rex.session), type(rex.block), type(rex.block.call), type(rex.client), type(rex.client.queue))
print(type(rex.session.view), type(rex.session.help), type(rex.session.focus_next_pane), type(rex.session.bogus), type(rex.session.list))
print(rex.sleep, rex.wait, rex.stop, rex.after, rex.every, rex.args, rex.session_id, rex.block_id)
print(select("#", rex.call("session.list")), select("#", rex.session.view{}), select("#", rex.block.call("com.superlogical.terminal", "title", {})), select("#", rex.invoke("x", { a = 1 })))
print(rex.call("session.list") == nil, rex.invoke("x") == nil, select("#", rex.on("bell", function() end)))
print(type(channel), type(coroutine), type(debug), type(io), type(os), type(require), type(dofile), type(loadstring), package.cpath, arg, _VERSION)
print(type(io.popen), type(os.execute), type(os.exit), type(os.getenv))
print(package.path)
