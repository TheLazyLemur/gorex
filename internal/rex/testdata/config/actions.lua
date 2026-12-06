rex.action{
  name = "hello",
  title = "Say Hello",
  description = "Says hello",
  category = "Greetings",
  keywords = "hi greet",
  args = { name = "string", n = "number?", flag = "boolean?" },
  run = function(ctx, args)
    return { ctx = ctx, args = args }
  end,
}
rex.action{
  name = "plain",
  title = "Plain",
  run = function(ctx, args) return args end,
}
rex.action{
  name = "fails",
  title = "Fails",
  run = function(ctx, args) error("it failed") end,
}
rex.action{
  name = "fails0",
  title = "Fails Zero",
  run = function(ctx, args) error("bare", 0) end,
}
rex.action{
  name = "queue",
  title = "Queue",
  run = function(ctx, args)
    rex.client.queue("pane.zoom")
    rex.client.queue("pane.split", { direction = "right" })
    return 7
  end,
}
rex.action{
  name = "queuefail",
  title = "Queue Fail",
  run = function(ctx, args)
    rex.client.queue("pane.zoom")
    error("after queue")
  end,
}
rex.action{
  name = "inv",
  title = "Invoke",
  run = function(ctx, args)
    return { rex.invoke("plain", { x = 1 }) }
  end,
}
rex.action{
  name = "invq",
  title = "Invoke Queue",
  run = function(ctx, args)
    local r = rex.invoke("queue")
    rex.client.queue("client.mode.exit_all")
    return r
  end,
}
rex.action{
  name = "invbad",
  title = "Invoke Bad",
  run = function(ctx, args)
    return { rex.invoke("nosuch") }
  end,
}
rex.action{
  name = "calls",
  title = "Calls",
  run = function(ctx, args)
    local v, e = rex.session.view{}
    local l, e2 = rex.call("session.list")
    return { label = v and v.label, failed = e ~= nil, n = l and #l.sessions, failed2 = e2 ~= nil }
  end,
}
rex.action{
  name = "forwards",
  title = "Forwards",
  run = function(ctx, args)
    local _, e = pcall(rex.session.lsit_blocks, {})
    local _, e2 = pcall(rex.client.inspct, {})
    local l = rex.session.list{}
    local c = rex.client.list{}
    return { e = (e:gsub("^.-:%d+: ", "")), e2 = (e2:gsub("^.-:%d+: ", "")), n = #l.sessions, clients = #c.clients }
  end,
}
rex.action{
  name = "exec",
  title = "Exec",
  run = function(ctx, args)
    return rex.exec{ "echo", "from action" }
  end,
}
rex.action{
  name = "schema",
  title = "Schema",
  args = { type = "object", properties = { a = { type = "string" } } },
  run = function(ctx, args) return args end,
}
rex.action{
  name = "rets",
  title = "Returns True",
  run = function() return true end,
}
rex.action{
  name = "nothing",
  title = "Nothing",
  run = function() end,
}
rex.action{
  name = "where",
  title = "Where",
  run = function()
    return { sleep = type(rex.sleep), on = type(rex.on), args = type(rex.args), sid = type(rex.session_id), bind = pcall(rex.bind, "ctrl+x", "pane.zoom") }
  end,
}
rex.bind("ctrl+h", "hello", { name = "x" })
rex.bind("ctrl+j", "hello", { bogus = 1 })
rex.bind("ctrl+k", "hello", { name = 5 })
rex.bind("ctrl+l", "hello")
rex.bind("ctrl+m", "nosuchaction")
rex.action{ name = "bad", title = "Bad", args = { a = "weird" }, run = function() end }
rex.action{ name = "repeats", title = "Repeats", repeats = true, run = function() end }
rex.bind("ctrl+q", function(ctx, ev)
  local queued = pcall(rex.client.queue, "pane.zoom")
  local invoked = rex.invoke("rets")
  rex.session.set_label{ label = table.concat({ tostring(queued), type(rex.sleep), type(rex.exec), tostring(invoked), ev.keybinding }, " ") }
  return true
end)
rex.bind("ctrl+g", function(ctx, ev)
  local r, why = rex.invoke("queue")
  rex.session.set_label{ label = "invoked " .. tostring(r) .. " " .. type(why) }
  return true
end)
