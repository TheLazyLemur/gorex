-- rex.json.null and rex.json.decode's keep_null, each line a probe whose result is printed, as Rex 1.1.0-preview.3 printed it.
local function show(...) local n = select("#", ...) local t = {} for i = 1, n do local v = select(i, ...) t[#t+1] = type(v) == "string" and string.format("%q", v) or tostring(v) end return table.concat(t, ", ") end
local function p(name, f, ...) local r = {pcall(f, ...)} if r[1] then print(name .. " -> " .. show(unpack(r, 2, table.maxn(r)))) else print(name .. " !! " .. (tostring(r[2]):gsub("^[^:]*:%d+: ", ""))) end end
local E = rex.json.encode
local D = rex.json.decode
local N = rex.json.null
p("null", function() return N, type(N), tostring(N), getmetatable(N) end)
p("null same", function() return N == rex.json.null, N == nil, N ~= N end)
p("null truthy", function() return N and "truthy" or "falsy" end)
p("null concat", function() return "x" .. tostring(N) end)
p("null arithmetic", function() return N + 1 end)
p("null index", function() return N.x end)
p("null call", function() return N() end)
p("null pairs", function() for _ in pairs(N) do end end)
p("encode null", function() return E(N), E({a = N, b = 1}), E({1, N, 3}), E({N}), E({N, N}), E({[2] = N}), E({[1] = 1, [3] = N}), E({{{N}}}) end)
p("encode null indented", function() return E({a = N, b = {N, 1}}, {indent = true}) end)
p("null as a key", function() return E({[N] = 1}) end)
p("null in a cycle", function() local t = {N} t[2] = t return E(t) end)
p("decode without keep_null", function() return E(D('{"a":null,"b":[1,null,3]}')), E(D('{"a":null,"b":[1,null,3]}', {})), E(D('{"a":null}', {keep_null = false})), E(D('{"a":null}', {keep_null = nil})) end)
p("decode with keep_null", function() return E(D('{"a":null,"b":[1,null,3]}', {keep_null = true})) end)
p("decode keep_null is truthiness", function() return E(D('{"a":null}', {keep_null = 1})), E(D('{"a":null}', {keep_null = 0})), E(D('{"a":null}', {keep_null = "no"})) end)
p("decoded nulls are rex.json.null", function() local v = D('[null,{"a":null}]', {keep_null = true}) return v[1] == N, v[2].a == N, #v end)
p("decode top null", function() return select("#", D("null")), select("#", D("null", {keep_null = true})), D("null", {keep_null = true}) == N, D("null") end)
p("decode options that are not tables", function() return E(D('[null,1]', "x")), E(D('[null,1]', 5)), E(D('[null,1]', false)), E(D('[null,1]', true)) end)
p("decode unknown option", function() return E(D('[null,1]', {keep_null = true, bogus = 1})) end)
p("decode bad text", function() return D("{bad", {keep_null = true}) end)
p("round trip", function() local s = '{"a":null,"b":[null,{"c":null}],"d":1}' return E(D(s, {keep_null = true})) == s, E(D(s, {keep_null = true}), {indent = true}) end)
p("round trip empty", function() return E(D('{"a":[],"b":{}}', {keep_null = true})) end)
