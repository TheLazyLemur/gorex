-- rex.match with options: each matcher as a word, called with no
-- options, with a prefix, and under a directory.
rex.set("resume.trust.t1", { command = { "tool", "--resume", rex.match.uuid { prefix = "T-" } } })
rex.set("resume.trust.t2", { command = { "tool2", "--name", rex.match.name } })
rex.set("resume.trust.t3", { command = { "tool3", "--file", rex.match.under("~/code") }, detect = true })
rex.set("resume.trust.t4", { command = { "tool4", "--id", rex.match.id { prefix = "ses_" } } })
rex.set("resume.trust.t5", { command = { "tool5", rex.match.uuid(), rex.match.uuid {}, rex.match.id() } })
rex.set("resume.trust.t6", { command = { "tool6", rex.match.under("/srv/x y"), rex.match.uuid { prefix = "a b" } } })
rex.set("resume.trust.t7", { command = { "tool7", rex.match.any {} }, detect = true })
rex.set("resume.trust.t8", { command = { "tool8", rex.match.uuid { prefix = 'q"\\' }, rex.match.under('/x"y'), rex.match.name }, detect = true, run = { "tool" } })
rex.set("resume.trust.t9", { command = { "tool9", rex.match.under("/x", 1) } })
