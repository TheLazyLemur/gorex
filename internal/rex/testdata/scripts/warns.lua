rex.exec({ "nonexistent-prog-xyz" }, { bogus = 1 })
rex.set("no.such.key", 1)
rex.action{ name = "a1", title = "one", run = function() end }
rex.action{ name = "a1", title = "again", run = function() end }
