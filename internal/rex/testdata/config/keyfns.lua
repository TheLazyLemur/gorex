local function dump(t)
  if type(t) ~= "table" then return tostring(t) end
  local keys = {}
  for k, v in pairs(t) do
    local s = tostring(k) .. "=" .. (type(v) == "table" and ("{" .. dump(v) .. "}") or (type(v) .. ":" .. tostring(v)))
    table.insert(keys, s)
  end
  table.sort(keys)
  return table.concat(keys, ",")
end
rex.bind("ctrl+g", function(ctx, ev) error("CTX " .. dump(ctx) .. " EV " .. dump(ev) .. " N " .. select("#", ctx, ev)) end)
rex.bind("ctrl+t", function() return true end)
rex.bind("ctrl+f", function() return false end)
rex.bind("ctrl+n", function() return nil end)
rex.bind("ctrl+o", function() return 1 end)
rex.bind("ctrl+p", function() return "yes" end)
rex.bind("ctrl+b>x", function(ctx, ev) error("SEQ EV " .. dump(ev)) end)
rex.bind("ctrl+[KeyQ]", function(ctx, ev) error("PHYS EV " .. dump(ev)) end)
rex.bind("shift+cmd+d", function(ctx, ev) error("SHIFT EV " .. dump(ev)) end)
rex.bind("ctrl+e", function() return false end)
rex.bind("ctrl+e", function() return true end)
rex.bind("ctrl+h", function() return true end)
rex.bind("ctrl+h", function() return false end)
rex.bind("ctrl+y", function() error({ code = 1 }) end)
rex.bind("ctrl+u", function() error("plain") end)
rex.bind("ctrl+k", function() rex.bind("ctrl+j", function() return true end); return true end)
rex.bind("ctrl+w", function() return rex.bind("ctrl+t", "pane.zoom") end)
rex.bind("ctrl+v", function() rex.mode("x") return true end)
rex.bind("ctrl+a", function(ctx, ev) error("A " .. ev.keybinding) end)
rex.bind("1", function(ctx, ev) error("ONE " .. ev.keybinding) end)
local function named(ctx, ev) error("NAMED " .. tostring(ev.keybinding) .. " " .. tostring(ev.physical_keybinding)) end
rex.bind("numpad_up", named)
rex.bind("numpad_1", named)
rex.bind("ctrl+[BrowserBack]", named)
rex.bind("caps_lock", named)
rex.bind("[MediaPlayPause]", named)
rex.bind("ctrl+numpad_enter", named)
rex.bind("alt+arrow_left", named)
-- A label holds no control character, so each is spelled as ^ and its code.
local function spelled(ctx, ev) rex.session.set_label{label = (ev.keybinding:gsub("%c", function(c) return "^" .. c:byte() end))} return true end
rex.bind("ctrl+tab", spelled)
rex.bind("ctrl+enter", spelled)
rex.bind("ctrl+escape", spelled)
rex.bind("ctrl+backspace", spelled)
-- A key with no code point is spelled as a US keyboard types it, else by its name.
rex.bind("ctrl+i", spelled)
rex.bind("alt+[", spelled)
rex.bind("shift+1", spelled)
rex.bind("ctrl+[IntlYen]", spelled)
