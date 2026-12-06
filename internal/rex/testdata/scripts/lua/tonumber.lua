-- tonumber's forms and bases (story 94), each line a probe whose result rex do prints, compared with Rex's.
local function show(...) local n = select("#", ...) local t = {} for i = 1, n do local v = select(i, ...) t[#t+1] = type(v) == "string" and string.format("%q", v) or tostring(v) end return table.concat(t, ", ") end
local function p(name, f, ...) local r = {pcall(f, ...)} if r[1] then print(name .. " -> " .. show(unpack(r, 2, table.maxn(r)))) else print(name .. " !! " .. tostring(r[2])) end end

for _, s in ipairs({"10", "  10  ", "0x10", "0X1f", "-0x10", " 0x10 ", "1e1", "1E+2", ".5", "5.", "", " ", "0x", "1e", "abc", "1a", "10 1", "inf", "-inf", "nan", "infinity", "0x1p4", "0x.8", "0x1.8p1", "1e400", "-1e400", "0b101", "1_000", "+5", "+0x10", "- 5", "\t5\n", "5\0", "0x7fffffffffffffff", "0xffffffffffffffff", "0x10000000000000000", "1e-400", "1.5e", "1.2.3", "08", "0e0"}) do
  p("tonumber " .. string.format("%q", s), tonumber, s)
end
p("tonumber nil", function() return tonumber(nil) end)
p("tonumber none", function() return tonumber() end)
p("tonumber table", function() return tonumber({}) end)
p("tonumber num", function() return tonumber(5) end)
p("base16", function() return tonumber("ff", 16) end)
p("base16 0x", function() return tonumber("0xff", 16) end)
p("base36", function() return tonumber("zz", 36) end)
p("base2", function() return tonumber("101", 2) end)
p("base2 bad", function() return tonumber("102", 2) end)
p("base8", function() return tonumber("8", 8) end)
p("base10", function() return tonumber("1.5", 10) end)
p("base10 int", function() return tonumber("15", 10) end)
p("base1", function() return tonumber("1", 1) end)
p("base37", function() return tonumber("1", 37) end)
p("base0", function() return tonumber("1", 0) end)
p("base str", function() return tonumber("10", "16") end)
p("base neg", function() return tonumber("-ff", 16) end)
p("base space", function() return tonumber(" ff ", 16) end)
p("base num", function() return tonumber(10, 16) end)
p("base empty", function() return tonumber("", 16) end)
p("base big", function() return tonumber("ffffffffffffffffff", 16) end)
p("base frac", function() return tonumber("10", 16.5) end)
p("base36 long", function() return tonumber(string.rep("z", 20), 36) end)
