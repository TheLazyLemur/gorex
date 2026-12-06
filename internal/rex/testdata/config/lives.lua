rex.action{
  name = "blocks",
  title = "Blocks",
  run = function(ctx, args)
    return {
      list = rex.call("session.list_blocks", { session_id = args.s }),
      floating = rex.call("session.describe_block", { session_id = args.s, block_id = args.b }).block,
      resolve = rex.call("target.resolve", { kinds = { "block" }, queries = { "main", "pop", "bg", "shell" } }),
      complete = rex.call("target.complete", { kinds = { "block" }, prefix = "" }),
    }
  end,
}
