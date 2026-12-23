-- rex.text (#329), each line a probe whose result rex do prints, compared with Rex's: widths of strings of every script and kind of character, cuts of them at every width, with and without an ellipsis, padding and wrapping, a fuzz list of mixed strings, and the errors.
local T = rex.text
local function q(s) return (s:gsub("[^%w ]", function(c) return string.format("\\%d", c:byte()) end)) end
local function show(...) local t = {} for i = 1, select("#", ...) do local v = select(i, ...) if type(v) == "table" then local u = {} for j, x in ipairs(v) do u[j] = q(x) end v = "#" .. #v .. "{[" .. table.concat(u, "][") .. "]}" else v = q(tostring(v)) end t[#t + 1] = v end return table.concat(t, ", ") end
-- the path of the file is in an error's text, which differs: drop it
local function p(name, f, ...) local r = {pcall(f, ...)} if not r[1] then r[2] = tostring(r[2]):gsub("^[^ ]*text.lua:%d+: ", "") end print(name .. ": " .. show(unpack(r, 2, table.maxn(r)))) end
local E = "\226\128\166" -- the ellipsis character
local corpus = {
  "abc", -- ASCII
  "\230\151\165\230\156\172\232\170\158", -- CJK
  "a\240\159\145\141\240\159\143\189b", -- emoji with skin tone
  "e\204\129", -- combining acute
  "a\204\129\204\130", -- two combining marks
  "\240\159\145\168\226\128\141\240\159\145\169\226\128\141\240\159\145\167", -- ZWJ family
  "\240\159\145\168\226\128\141\240\159\145\169\226\128\141\240\159\145\167\226\128\141\240\159\145\166", -- ZWJ family of four
  "\240\159\167\145\226\128\141\240\159\164\157\226\128\141\240\159\167\145", -- ZWJ handshake
  "\240\159\145\169\240\159\143\189\226\128\141\240\159\146\187", -- woman technologist
  "\226\157\164\239\184\143\226\128\141\240\159\148\165", -- heart on fire
  "\240\159\135\175\240\159\135\181", -- flag
  "\240\159\135\175", -- lone regional indicator
  "\240\159\135\175\240\159\135\181\240\159\135\186", -- three regional indicators
  "\240\159\135\175\240\159\135\181\240\159\135\186\240\159\135\184", -- two flags
  "\240\159\143\180\243\160\129\167\243\160\129\162\243\160\129\165\243\160\129\174\243\160\129\167\243\160\129\191", -- England flag
  "\226\152\186\239\184\143", -- VS16 smiley
  "\226\152\186", -- text smiley
  "\226\157\164", -- heart
  "\226\157\164\239\184\143", -- heart with VS16
  "\226\157\164\239\184\142", -- heart with VS15
  "1\239\184\143\226\131\163", -- keycap
  "#\239\184\143\226\131\163", -- keycap hash
  "\239\189\177", -- half-width katakana
  "\239\189\177\239\190\158", -- half-width voiced mark
  "\239\188\161", -- full-width A
  "\194\177", -- plus-minus
  "\227\128\128", -- ideographic space
  "\237\149\156\234\176\129", -- hangul syllables
  "\225\132\128\225\133\161\225\134\168", -- hangul jamo
  "\225\133\159\225\133\160", -- hangul filler
  "\224\184\129\224\184\179", -- Thai SARA AM
  "\224\164\149\224\165\141\224\164\183", -- Devanagari conjunct
  "\224\164\149\224\165\141", -- Devanagari virama
  "\216\128a", -- Arabic number sign
  "\240\145\130\189\240\145\130\1891", -- Kaithi number sign, a format character that prepends, twice then a digit
  "\240\145\131\141a", -- Kaithi number sign above
  "\240\145\143\145a", -- Tulu-Tigalari prepend
  "\215\169\215\156\215\149\215\157", -- Hebrew
  "\217\133\216\177\216\173\216\168\216\167", -- Arabic
  "\226\128\139", -- ZWSP
  "\226\128\141", -- ZWJ alone
  "\239\184\143", -- VS16 alone
  "a\226\128\141b", -- a ZWJ b
  "\226\128\141\240\159\145\141", -- ZWJ emoji
  "x\194\173x", -- soft hyphen
  "a\226\129\160b", -- word joiner
  "\239\187\191", -- BOM
  "\204\129", -- lone combining mark
  "\204\129a", -- combining mark then a
  "\230\151\165\204\129", -- CJK with combining
  "\230\151\165\239\184\143", -- CJK with VS16
  "\240\159\152\128\239\184\142", -- emoji with VS15
  "\27[31mred\27[0m", -- ANSI colour
  "a\9b", -- tab
  "a\10b", -- newline
  "a\13b", -- carriage return
  "a\13\10b", -- CRLF
  "a\0b", -- NUL
  "a\127b", -- DEL
  "a\194\133b", -- C1 control
  "a\226\128\168b", -- line separator
  "a\194\160b", -- NBSP
  "\238\128\128", -- private use
  "\239\191\189", -- replacement char
  "\239\191\191", -- noncharacter
  "\244\143\191\191", -- max code point
  "\240\160\128\128", -- plane 2 ideograph
  "\243\160\128\160", -- tag character
  "\243\160\132\128", -- variation selector 17
  "\226\148\128\226\148\130\226\148\140\226\148\144", -- box drawing
  "\226\150\136\226\150\128\226\150\132", -- block elements
  "\226\152\133\226\151\139", -- ambiguous width star
  "\226\140\154", -- emoji presentation sign
  "\226\140\154\239\184\142", -- watch with VS15
  "\226\134\148\239\184\143", -- arrow with VS16
  "\194\169\239\184\143", -- copyright with VS16
  "\240\159\128\132", -- Mahjong tile
  "\227\138\151", -- circled ideograph
  "\255", -- invalid: lone 0xff
  "a\255b", -- invalid: ascii around
  "\192\128", -- invalid: overlong
  "\237\160\128", -- invalid: surrogate
  "\244\144\128\128", -- invalid: past U+10FFFF
  "\240\159", -- invalid: truncated 4-byte
  "\226\130", -- invalid: truncated 3-byte
  "\128\191", -- invalid: lone continuation
  "\230\151a", -- invalid: truncated before ascii
  "\230\151\165\230\151", -- invalid: cut CJK after CJK
  "\255\204\129", -- invalid: then combining
  "a\204", -- invalid: combining after
  "\248\136\128\128\128", -- invalid: 5-byte lead
  "\240\159\145\141\240\159", -- invalid: cut emoji then emoji
  "\240\128\128\128", -- invalid: 4-byte overlong
  "h\195\169llo w\195\182rld \230\151\165\230\156\172\232\170\158 \240\159\145\141\240\159\143\189 ok", -- mixed
  "the quick brown fox jumps over the lazy dog", -- sentence
  "  two  spaces  ", -- spaces
  "\230\151\165\230\156\172\232\170\158\227\129\174\230\150\135\231\171\160\227\130\146\230\138\152\227\130\138\232\191\148\227\129\153 \227\131\134\227\130\185\227\131\136", -- CJK sentence
  "\240\159\145\141\240\159\143\189 ok \240\159\135\175\240\159\135\181 go \240\159\145\168\226\128\141\240\159\145\169\226\128\141\240\159\145\167 fam", -- emoji sentence
}
for i, s in ipairs(corpus) do
  p("width " .. i, T.width, s)
  for _, w in ipairs{0, 1, 2, 3, 4, 5, 8} do
    p("truncate " .. i .. " " .. w, T.truncate, s, w)
    p("truncate_left " .. i .. " " .. w, T.truncate_left, s, w)
    p("truncate ellipsis " .. i .. " " .. w, T.truncate, s, w, E)
    p("truncate_left ellipsis " .. i .. " " .. w, T.truncate_left, s, w, E)
    p("pad " .. i .. " " .. w, T.pad, s, w)
    p("wrap " .. i .. " " .. w, T.wrap, s, w)
  end
end

-- strings of pieces drawn by a generator of fixed seed
local pieces = {"a", "b", "c", " ", " ", "  ", "\n", "\r\n", "\r", "\t", "\0", "\27", "\255", "\226\130", "\204\129", "\226\128\139", "\226\128\141",
  "\239\184\143", "\230\151\165", "\230\156\172", "\237\149\156", "\240\159\145\141", "\240\159\143\189", "\240\159\135\175", "\240\159\135\181",
  "\239\189\177", "\227\128\128", "\194\160", "\226\152\186", "\226\157\164", "\224\164\149",}
local seed = 12345
local function rnd(n) seed = (seed * 1103515245 + 12345) % 2147483648 return math.floor(seed / 65536) % n + 1 end
for i = 1, 300 do
  local t = {}
  for _ = 1, rnd(12) do t[#t + 1] = pieces[rnd(#pieces)] end
  local s = table.concat(t)
  local w = rnd(10) - 1
  p("fuzz width " .. i, T.width, s)
  p("fuzz truncate " .. i, T.truncate, s, w)
  p("fuzz truncate_left " .. i, T.truncate_left, s, w)
  p("fuzz truncate ellipsis " .. i, T.truncate, s, w, pieces[rnd(#pieces)] .. pieces[rnd(#pieces)])
  p("fuzz truncate_left ellipsis " .. i, T.truncate_left, s, w, pieces[rnd(#pieces)] .. pieces[rnd(#pieces)])
  p("fuzz pad " .. i, T.pad, s, w)
  p("fuzz wrap " .. i, T.wrap, s, w)
end

-- the rules of the issue
p("fits", T.truncate, "hello", 5, E)
p("ellipsis", T.truncate, "hello world", 5, E)
p("ellipsis left", T.truncate_left, "hello world", 5, E)
p("wide ellipsis", T.truncate, "hello world", 3, "\230\151\165\230\156\172")
p("pad right", T.pad, "\230\151\165", 3)
p("pad ignores more", T.pad, "ab", 4, "right", {})
p("wrap long word", T.wrap, "supercalifragilistic word", 6)
p("wrap blank lines", T.wrap, "ab\n\ncd", 10)
p("wrap trailing newline", T.wrap, "ab\n", 10)
p("wrap empty", T.wrap, "", 10)
p("number is text", T.width, 12.5)
p("number is text for truncate", T.truncate, 12345, 3)
p("number ellipsis", T.truncate, "abcdef", 3, 5)

-- errors
for _, f in ipairs{"truncate", "truncate_left", "pad", "wrap"} do
  p(f .. " nil", T[f], nil, 1)
  p(f .. " table", T[f], {}, 1)
  p(f .. " no arguments", T[f])
  p(f .. " no width", T[f], "abc")
  p(f .. " nil width", T[f], "abc", nil)
  p(f .. " string width", T[f], "abc", "2")
  p(f .. " boolean width", T[f], "abc", true)
  p(f .. " table width", T[f], "abc", {})
  p(f .. " fraction", T[f], "abc", 3.5)
  p(f .. " negative", T[f], "abc", -1)
  p(f .. " nan", T[f], "abc", 0 / 0)
  p(f .. " inf", T[f], "abc", 1 / 0)
  p(f .. " -inf", T[f], "abc", -1 / 0)
  p(f .. " too big", T[f], "abc", 2147483648)
  p(f .. " whole float", T[f], "abc", 2.0)
end
p("width nil", T.width, nil)
p("width table", T.width, {})
p("width boolean", T.width, true)
p("width no arguments", T.width)
p("width extra", T.width, "a", "b")
p("truncate ellipsis table", T.truncate, "abc", 5, {})
p("truncate ellipsis boolean", T.truncate, "abcdef", 3, true)
p("truncate nil ellipsis", T.truncate, "abcdef", 3, nil)
p("truncate_left ellipsis table", T.truncate_left, "abc", 5, {})
p("type", function() return type(T) end)
for _, name in ipairs{"width", "truncate", "truncate_left", "pad", "wrap"} do p("function " .. name, function() return type(T[name]) end) end
p("rex.text is the same table", function() return rex.text == T end)
