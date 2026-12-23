-- rex.fs (#328), each line a probe whose result rex do prints, compared with Rex's, over the fixture folder in rex.args.fx (see fsCases): a file, a directory, links, a dangling link, a fifo, a 20 MiB file, an unreadable file, and what stands where a directory is wanted.
local fx = rex.args.fx
local fs = rex.fs
-- the folder with its links followed, which a path shows as, and without
local real = fs.realpath(fx)
local function plain(s)
  for _, root in ipairs{real, fx} do
    local from, to = s:find(root, 1, true)
    while from do
      s = s:sub(1, from - 1) .. "<fx>" .. s:sub(to + 1)
      from, to = s:find(root, 1, true)
    end
  end
  return s
end
local function show(...)
  local t = {}
  for i = 1, select("#", ...) do
    local v = select(i, ...)
    if type(v) == "table" then v = rex.json.encode(v) elseif type(v) == "string" and #v > 100 then v = #v .. " bytes" end
    t[#t + 1] = plain(tostring(v):gsub("^[^ ]*fs.lua:%d+: ", ""))
  end
  return table.concat(t, " | ")
end
local function p(name, f, ...) print(name .. ": " .. show(select(2, pcall(f, ...)))) end
-- the stat of a path but for what differs by the system, its size where it is a directory
local function st(path)
  local s, e = fs.stat(path)
  if not s then return nil, e end
  return { s.kind, s.kind ~= "directory" and s.size or "-", type(s.mtime), s.executable }
end
local function names(path)
  local list, e = fs.list(path)
  if not list then return nil, e end
  local t = {}
  for i, item in ipairs(list) do t[i] = item.name .. ":" .. item.kind .. (item.link and ":link" or "") end
  return t
end

p("type", function() return type(fs) end)
for _, name in ipairs{"exists", "home_dir", "list", "mkdir", "read", "realpath", "script_dir", "stat", "write"} do p("function " .. name, function() return type(fs[name]) end) end
p("home_dir", function() return fs.home_dir() == os.getenv("HOME"), type(fs.home_dir()) end)
p("script_dir at the top", function() return fs.script_dir() == nil end)
p("script_dir under pcall", pcall, fs.script_dir)
p("script_dir of a string", function() return loadstring("return rex.fs.script_dir()")() end)
p("script_dir of a coroutine", function() return coroutine.wrap(function() return rex.fs.script_dir() == nil end)() end)
p("script_dir of dofile", function() return dofile(fx .. "/dir.lua") end)

for _, name in ipairs{"file.txt", "dir", "link", "dlink", "dangling", "fifo", "unreadable", "nope", "dir/", "dir//a.txt", "dir/../file.txt", "file.txt/x", "file.txt/", "link/", "dangling/", "nope/x", "noaccess/f"} do
  p("exists " .. name, fs.exists, fx .. "/" .. name)
  p("stat " .. name, st, fx .. "/" .. name)
  p("read " .. name, function() local d, e = fs.read(fx .. "/" .. name) return d and #d, e end)
  p("list " .. name, names, fx .. "/" .. name)
  p("realpath " .. name, fs.realpath, fx .. "/" .. name)
end
p("stat fields", function() local t = {} for k, v in pairs(fs.stat(fx .. "/file.txt")) do t[#t + 1] = k .. ":" .. type(v) end table.sort(t) return t end)
p("stat mtime", function() local s = fs.stat(fx .. "/file.txt") return s.mtime > 1e9, s.mtime % 1 ~= 0 end)
p("stat /", function() return fs.stat("/").kind end)
p("list root", names, fx)
p("list order", names, fx .. "/dir")
p("read file", fs.read, fx .. "/file.txt")
p("read big", function() return #fs.read(fx .. "/big.bin") end)
p("read dir", fs.read, fx .. "/dir")
p("realpath .", function() return fs.realpath(".") ~= nil end)
p("realpath", function() return fs.realpath(fx .. "/link") end)
p("relative", function() return fs.exists("."), fs.exists("./nope"), fs.exists("~"), fs.exists("~/") end)

-- empty paths and arguments of the wrong type raise
for _, name in ipairs{"exists", "list", "mkdir", "read", "realpath", "stat", "write"} do
  p(name .. " empty", fs[name], "")
  p(name .. " nil", fs[name])
  p(name .. " number", fs[name], 5)
  p(name .. " table", fs[name], {})
  p(name .. " boolean", fs[name], true)
end
for _, v in ipairs{5, true, {}} do p("write data " .. type(v), fs.write, fx .. "/w/x", v) end
p("write data nil", fs.write, fx .. "/x")
p("write empty path, data number", fs.write, "", 5)
p("write path number, data number", fs.write, 5, 5)
p("nul", function() return {fs.exists("a\0b")}, {fs.read("a\0b")}, {fs.write("a\0b", "x")}, {fs.mkdir("a\0b")}, {fs.stat("a\0b")}, {fs.list("a\0b")}, {fs.realpath("a\0b")} end)

-- writing
local w = fx .. "/w"
p("mkdir", fs.mkdir, w)
p("mkdir again", fs.mkdir, w)
p("mkdir parents", fs.mkdir, w .. "/a/b/c")
p("mkdir trailing", fs.mkdir, w .. "/t/")
p("mkdir over a file", fs.mkdir, fx .. "/file.txt")
p("mkdir under a file", fs.mkdir, fx .. "/file.txt/x")
p("mkdir over a link", fs.mkdir, fx .. "/dlink")
p("mkdir over a dangling link", fs.mkdir, fx .. "/dangling")
p("mkdir /", fs.mkdir, "/")
p("write", fs.write, w .. "/n.txt", "abc")
p("read back", fs.read, w .. "/n.txt")
p("write again", fs.write, w .. "/n.txt", "z")
p("read back again", fs.read, w .. "/n.txt")
p("write empty", function() fs.write(w .. "/e.txt", "") return st(w .. "/e.txt") end)
p("write mode", function() fs.write(w .. "/m.txt", "x") return fs.stat(w .. "/m.txt").executable end)
p("write bytes", function() fs.write(w .. "/b.bin", "a\0b\255") return #fs.read(w .. "/b.bin") end)
p("write text", function() fs.write(w .. "/u", "héllo") return fs.read(w .. "/u") end)
p("write missing parent", fs.write, w .. "/zz/n.txt", "a")
p("write dir", fs.write, w, "a")
p("write dir with slash", fs.write, fx .. "/dir/", "a")
p("write through a link", function() fs.write(fx .. "/link", "HELLO") return fs.read(fx .. "/file.txt") end)
p("write replaces the file", function() fs.write(fx .. "/hard", "NEW") return fs.read(fx .. "/file.txt") == "NEW", fs.read(fx .. "/hard") end)
p("write into a directory that cannot be written", fs.write, fx .. "/readonly/f", "q")
p("write to a dangling link", function() local ok, e = fs.write(fx .. "/dangling", "q") return ok, e, fs.exists(fx .. "/nowhere") end)
p("write unreadable", fs.write, fx .. "/unreadable", "q")
p("write to a fifo", fs.write, fx .. "/fifo", "q")
p("write under a file", fs.write, fx .. "/file.txt/x", "q")
p("write into a directory without access", fs.write, fx .. "/noaccess/g", "q")
p("mkdir into a directory without access", fs.mkdir, fx .. "/noaccess/g")
p("list a directory without access", names, fx .. "/noaccess")
p("list made", names, w)
