local function other(ctx)
  for _, s in ipairs(rex.session.list{}.sessions) do
    if s.session_id ~= ctx.session_id then return s.session_id end
  end
end
local function why(f, ...)
  local ok, e = pcall(f, ...)
  return ok and "ok" or (tostring(e):gsub("^.-:%d+: ", ""))
end
rex.action{
  name = "anyview",
  title = "Any View",
  run = function(ctx, args)
    local v = rex.session.view{ session_id = args.s }
    local b = rex.session.list_blocks{ session_id = args.s }
    local c = rex.call("session.list_blocks", { session_id = args.s })
    return { label = v.label, blocks = #b.blocks, called = #c.blocks }
  end,
}
rex.action{
  name = "anyneeds",
  title = "Any Needs",
  run = function(ctx, args)
    return {
      attach = why(rex.session.attach, { session_id = args.s }),
      detach = why(rex.session.detach, { session_id = args.s }),
      clients = why(rex.client.list, { session_id = args.s }),
      keymap = why(rex.client.keymap, {}),
      missing = why(rex.session.view, { session_id = args.missing }),
      malformed = why(rex.session.view, { session_id = "nope" }),
    }
  end,
}
rex.bind("ctrl+q", function(ctx, ev)
  local id = other(ctx)
  rex.session.set_label{ session_id = id, label = "key " .. #rex.session.list_blocks{ session_id = id }.blocks }
  return true
end)
