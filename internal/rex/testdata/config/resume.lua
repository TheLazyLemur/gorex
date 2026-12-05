-- Program Resume rules: a new rule, a built-in rule changed in part,
-- one replaced whole, and settings that are not resume ones.
rex.set("resume.trust.ssh", {
  command = { "ssh", rex.match.any },
  flags = { ["-A"] = "keep" },
  detect = true,
})
rex.set("resume.trust.claude.flags.--dangerously-skip-permissions", "drop")
rex.set("resume.trust.codex", { command = { "codex", "resume", rex.match.uuid }, dir = { "~/src" } })
rex.set("resume.trust.vim", { command = { "vim", rex.match.any }, run = { "nvim" }, kept_env = { "VIMINIT" } })
rex.set("resume.trust.gemini", false)
