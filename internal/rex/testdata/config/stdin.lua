-- What would read stdin fails in a configuration file (story 95).
print((pcall(io.read)), (pcall(io.read, 5)), (pcall(io.lines)), (pcall(dofile)), (pcall(loadfile)))
print((pcall(io.stdin.read, io.stdin)), (pcall(io.stdin.lines, io.stdin)), (pcall(function() return io.input():read() end)))
print(select(2, pcall(io.lines, nil)))
print(select(2, pcall(loadfile, nil)))
io.lines()
