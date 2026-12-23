package rex

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// TestDifferentialExecEnvironmentNames runs, on a throwaway Rex and a
// GoRex server whose variable is spelt Path, as Windows spells it, and in
// rex do in each CLI, commands that name environment variables in one
// case or another, and compares what each gave.
func TestDifferentialExecEnvironmentNames(t *testing.T) {
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	// given
	// ... a throwaway Rex and a GoRex server, their variable spelt Path, and
	// ... one more variable of their own
	testHome(t)
	gorex := gorexCLIBin(t)
	path := os.Getenv("PATH")
	t.Cleanup(func() { os.Setenv("PATH", path) })
	os.Unsetenv("PATH")
	os.Setenv("Path", path)
	t.Setenv("Zz_Parent", "parent")
	rexDir, ourDir := startRex(t), testDir(t)
	c, _ := serveAt(t, ourDir)
	defer c.Shutdown()

	// when
	// ... each runs the commands, in actions and in rex do
	rex, ours := envActions(t, rexDir), envActions(t, ourDir)
	rexDo, ourDo := envDo(t, bin, rexDir), envDo(t, gorex, rexDir)

	// then
	// ... each command went the same way on both
	t.Logf("Rex:\n%s\nRex's rex do:\n%s", rex, rexDo)
	if rex != ours {
		t.Errorf("Rex:\n%s\nGoRex:\n%s", rex, ours)
	}
	if rexDo != ourDo {
		t.Errorf("Rex's rex do:\n%s\nGoRex's:\n%s", rexDo, ourDo)
	}
}

// envCases are Lua that names variables in one case or another, after
// envPrelude.
func envCases() []stopCase {
	cases := []stopCase{
		{"bare", `return rex.exec({"cmd", "/c", "echo hi"})`},
		{"env_path", `return rex.exec({"standin", "print", "hi"}, { env = { pAtH = dir } })`},
		{"clear_env_path", `return rex.exec({"standin", "print", "hi"}, { clear_env = true, env = { path = dir } })`},
		{"path_removed", `return rex.exec({standin, "printenv", "PATH"}, { env = { path = false } })`},
		{"path_spelling", `return vars("PATH", { env = { path = dir } })`},
		{"inherited", `return vars("ZZ_")`},
		{"overridden", `return vars("ZZ_", { env = { ZZ_PARENT = "child" } })`},
		{"removed", `return vars("ZZ_", { env = { zz_parent = false } })`},
	}
	// Two spellings of one name in env, the later written first or last.
	for i, env := range []string{
		`zz_a = "1", ZZ_A = "2"`,
		`ZZ_B = "1", zz_b = "2"`,
		`zz_c = "1", Zz_c = "2", zZ_c = "3"`,
		`zZ_d = "1", Zz_d = "2", zz_d = "3"`,
		`ZZ_e = "x", zz_e = false`,
		`zz_f = false, ZZ_f = "y"`,
		`q = "1", zz_long_name_g = "first", Q = "2", ZZ_LONG_NAME_G = "second"`,
		`ZZ_PARENT = "1", zz_parent = "2"`,
	} {
		cases = append(cases, stopCase{fmt.Sprintf("twice_%d", i), `return vars("ZZ_", { env = { ` + env + ` } })`})
	}
	// More, made up at random: names of up to four spellings, some removed.
	random := rand.New(rand.NewPCG(484, 0))
	for i := range 12 {
		var env []string
		for _, name := range []string{"zz_one", "zz_two"} {
			seen := map[string]bool{}
			for range 1 + random.IntN(4) {
				spelling := []byte(name)
				for j := range spelling {
					if random.IntN(2) == 0 {
						spelling[j] = byte(unicode.ToUpper(rune(spelling[j])))
					}
				}
				value := strconv.Quote(strconv.Itoa(random.IntN(100)))
				if random.IntN(4) == 0 {
					value = "false"
				}
				if !seen[string(spelling)] {
					seen[string(spelling)] = true
					env = append(env, string(spelling)+" = "+value)
				}
			}
		}
		cases = append(cases, stopCase{fmt.Sprintf("random_%d", i), `return vars("ZZ_", { env = { ` + strings.Join(env, ", ") + ` } })`})
	}
	return cases
}

// envPrelude is what envCases use: standin, its directory, and vars, the
// variables a command got whose names begin with prefix in any case. dir
// is where standin writes its environment.
func envPrelude(dir string) string {
	return `local standin, dir, file = ` + strconv.Quote(standinBin) + `, ` + strconv.Quote(filepath.Dir(standinBin)) + `, ` + strconv.Quote(filepath.Join(dir, "env")) + `
local function vars(prefix, opts)
  rex.exec({ standin, "env", file }, opts)
  local out = {}
  for line in rex.fs.read(file):gmatch("[^\r\n]+") do
    if line:sub(1, #prefix):upper() == prefix then
      if prefix == "PATH" then line = line:match("^[^=]*") .. (line:match("=(.*)") == dir and " as given" or " other") end
      out[#out + 1] = line
    end
  end
  return table.concat(out, "; ")
end
`
}

// envActions runs each of envCases in an action of the server in dir.
func envActions(t *testing.T, dir string) string {
	t.Helper()
	var lua strings.Builder
	lua.WriteString(envPrelude(dir))
	for _, sc := range envCases() {
		fmt.Fprintf(&lua, "rex.action{ name = %q, title = %q, run = function(ctx, args)\n  %s\nend }\n", sc.name, sc.name, sc.run)
	}
	writeFile(t, filepath.Join(dir, "init.lua"), lua.String())
	app, err := dialSocket(socketIn(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	must(t, app, "server.config_reload", map[string]any{}, nil)
	var out strings.Builder
	for _, sc := range envCases() {
		var res json.RawMessage
		err := app.Call("client.action", map[string]any{"action": sc.name}, &res)
		fmt.Fprintf(&out, "%s: %s %v\n", sc.name, res, err)
	}
	return out.String()
}

// envDo runs each of envCases in the CLI bin's rex do, its variable spelt
// Path, reaching the server in dir.
func envDo(t *testing.T, bin, dir string) string {
	t.Helper()
	var out strings.Builder
	for _, sc := range envCases() {
		args := []string{"do", "-e", envPrelude(dir) + sc.run}
		cmd := guardedCmd(t, bin, socketIn(dir), nil, args...)
		for i, kv := range cmd.Env {
			if v, ok := strings.CutPrefix(kv, "PATH="); ok {
				cmd.Env[i] = "Path=" + v
			}
		}
		var text bytes.Buffer
		cmd.Stdout, cmd.Stderr = &text, &text
		err := finish(t, cmd, args, nil)
		fmt.Fprintf(&out, "%s: %s %v\n", sc.name, text.String(), err)
	}
	return out.String()
}
