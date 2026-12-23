-- 0 and -0.0 as constants of one function, as Rex 1.1.0-preview.3 printed them.
local function two(a, b) print("0, -0.0", 1/a, 1/b) end
two(0, -0.0)
local function rev(a, b) print("-0.0, 0", 1/a, 1/b) end
rev(-0.0, 0)
local function fold() print("folded", 1/(-0.0), 1/(0*-1), -0.0 == 0, 1/0, 1/-0) end
fold()
local function locals() local a, b, c = 0, -0.0, 0.0 print("locals", 1/a, 1/b, 1/c) end
locals()
local function neg() local x = -0 print("-0", 1/x, 1/(-x)) end
neg()
