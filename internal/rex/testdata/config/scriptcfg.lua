rex.bind("ctrl+t", "pane.split")
rex.bind("ctrl+u", function() return false end)
rex.action{
  name = "labelled",
  title = "Labelled",
  run = function(ctx, args)
    rex.session.set_label{ label = "by action " .. ctx.origin }
    return 1
  end,
}
