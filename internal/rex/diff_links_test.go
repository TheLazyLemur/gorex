//go:build darwin || freebsd || linux || windows

package rex

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// linkFolder is a folder of a file, a directory, and links to them, to
// nowhere and to themselves, and on Windows junctions too, with the
// names of what a test tries rex.fs with.
func linkFolder(t *testing.T) (string, []string) {
	t.Helper()
	dir := testDir(t)
	writeFile(t, filepath.Join(dir, "file"), "hello")
	writeFile(t, filepath.Join(dir, "dir", "inner"), "in")
	names := []string{"file", "dir", "nope"}
	for _, l := range [][2]string{{"flink", "file"}, {"dlink", "dir"}, {"dangling", "nowhere"}, {"loop", "loop"}, {"l1", "l2"}, {"l2", "l1"}, {"chain", "dangling"}, {"under", filepath.Join("file", "x")}} {
		if err := os.Symlink(l[1], filepath.Join(dir, l[0])); err != nil {
			t.Fatal(err)
		}
		names = append(names, l[0])
	}
	return dir, append(names, junctions(t, dir)...)
}

// linkScript tries rex.fs on each of names in dir, and on paths under it.
const linkScript = `local fs = rex.fs
local function show(...)
  local t = {}
  for i = 1, select("#", ...) do t[i] = tostring((select(i, ...))) end
  return (table.concat(t, " | "):gsub("[\r\n]", " "))
end
local function p(name, f, ...) print(name .. ": " .. show(select(2, pcall(f, ...)))) end
local function stat(path, opts)
  local s, e = fs.stat(path, opts)
  if not s then return nil, e end
  return s.kind, s.kind == "file" and s.size, s.executable
end
local function list(path)
  local l, e = fs.list(path)
  if not l then return nil, e end
  for i, item in ipairs(l) do l[i] = item.name .. ":" .. item.kind .. (item.link and ":link" or "") end
  return table.concat(l, " ")
end
p("list", list, dir)
for _, n in ipairs(names) do
  for _, tail in ipairs(tails) do
    local q, m = dir .. "/" .. n .. tail, n .. tail
    p("exists " .. m, fs.exists, q)
    p("stat " .. m, stat, q)
    p("stat without following " .. m, stat, q, { follow = false })
    p("list " .. m, list, q)
    p("read " .. m, fs.read, q)
    p("realpath " .. m, fs.realpath, q)
    p("mkdir " .. m, fs.mkdir, q)
    p("mkdir exclusive " .. m, fs.mkdir, q, { exclusive = true })
    p("write " .. m, fs.write, q, "hello")
  end
end
p("list after", list, dir)
p("list what the links lead to", list, dir .. "/dir")
for _, n in ipairs(names) do p("symlink over " .. n, fs.symlink, "file", dir .. "/" .. n) end
for _, n in ipairs(names) do p("remove " .. n, fs.remove, dir .. "/" .. n) end
p("list at the end", list, dir)
p("list what the removed links led to", list, dir .. "/dir")
`

// rexBefore3 says whether the rex at bin is older than 1.1.0-preview.3.
func rexBefore3(t *testing.T, bin string) bool {
	t.Helper()
	out, err := exec.Command(bin, "version").Output()
	m := regexp.MustCompile(`api: revision (\d+)`).FindSubmatch(out)
	if err != nil || m == nil {
		t.Fatalf("%s version: %v\n%s", bin, err, out)
	}
	rev, _ := strconv.Atoi(string(m[1]))
	return rev < 65
}

// TestDifferentialFSLinks runs rex.fs in both CLIs' rex do over links
// that lead somewhere, nowhere and round in circles.
func TestDifferentialFSLinks(t *testing.T) {
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	// given
	// ... for each CLI, a folder of links and a script that tries rex.fs on them
	server := startRex(t)
	tails := `"", "/", "/x", "/x/y"`
	run := func(bin string) []string {
		dir, names := linkFolder(t)
		script := filepath.Join(testDir(t), "links.lua")
		for i, n := range names {
			names[i] = strconv.Quote(n)
		}
		writeFile(t, script, "local dir, names, tails = "+strconv.Quote(dir)+", {"+strings.Join(names, ", ")+"}, {"+tails+"}\n"+linkScript)
		out, errOut, err := guardedCLI(t, bin, socketIn(server), nil, "", "do", script)
		if err != nil {
			t.Fatalf("%s: %v\n%s", bin, err, errOut)
		}
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(out), real, "<real>"), dir, "<dir>"), "\n")
	}

	// when
	// ... each CLI runs it
	rex, ours := run(bin), run(gorexCLIBin(t))

	// then
	// ... each call went the same way in both
	if len(rex) != len(ours) {
		t.Fatalf("Rex printed %d lines, GoRex %d", len(rex), len(ours))
	}
	older := rexBefore3(t, bin)
	for i := range rex {
		want := rex[i]
		if older {
			var ok bool
			if want, ok = linkWording3(want); !ok {
				continue
			}
		}
		if ours[i] != want {
			t.Errorf("Rex:   %s\nGoRex: %s", rex[i], ours[i])
		}
	}
}

// linkWording3 is a line Rex 1.1.0-preview.2 printed for linkScript in
// preview.3's words, or not ok for an option or function preview.2 does
// not know.
func linkWording3(line string) (string, bool) {
	call, said, _ := strings.Cut(line, ": ")
	switch {
	case strings.HasPrefix(call, "mkdir exclusive ") || strings.HasPrefix(call, "stat without following ") ||
		strings.HasPrefix(call, "symlink ") || strings.HasPrefix(call, "remove ") || call == "list at the end":
		return "", false
	case strings.HasPrefix(call, "mkdir "):
		said = strings.Replace(said, ": file exists", ": is a link that leads nowhere", 1)
	case strings.HasPrefix(call, "realpath ") || strings.HasPrefix(call, "write ") && !strings.Contains(call, "/"):
		said = strings.Replace(said, ": too many levels of symbolic links", ": EvalSymlinks: too many links", 1)
	}
	return call + ": " + said, true
}
