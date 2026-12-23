//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"
)

// A restored terminal whose program a trust rule lets run again starts
// its shell with a resume job: files in a directory of their own that the
// shell reads once its startup files have run, which start the program as
// the shell's first job, after the hooks of its first prompt, as one the
// user typed. The job's files go as the shell reads them.

// resumeJob is the program a restored terminal's shell starts, its
// command and the variables it keeps, and root, where its files go.
type resumeJob struct {
	root    string
	argv    []string
	vars    []string
	program string
	rule    string
}

// errShellUnsupported is a shell GoRex cannot start a job in, and
// errEnvUnsupported a job whose variables it cannot set there.
var (
	errShellUnsupported = errors.New("shell_unsupported")
	errEnvUnsupported   = errors.New("env_unsupported")
)

// shellKind is the kind of shell a program is, by its name.
func shellKind(path string) string {
	return strings.TrimPrefix(filepath.Base(path), "-")
}

// prepare writes the job's files for the shell at path and gives the
// arguments and environment the shell starts with; login says whether
// it starts as a login shell, whose profile the job then reads.
func (j *resumeJob) prepare(path string, argv, env []string) ([]string, []string, error) {
	// Windows shells take the job on their command line, as Rex's do.
	switch strings.ToLower(filepath.Base(path)) {
	case "powershell.exe", "pwsh.exe":
		return append(argv[:1], "-NoLogo", "-NoExit", "-EncodedCommand", powershellJob(j.argv, j.vars)), env, nil
	case "cmd.exe":
		line, err := cmdJob(path, j.argv, j.vars)
		if err != nil {
			return argv, env, err
		}
		return []string{rawLine + line}, env, nil
	case "bash.exe":
		if !msysBash(path) {
			return argv, env, errShellUnsupported
		}
		line, err := gitBashJob(j.argv, j.vars)
		if err != nil {
			return argv, env, err
		}
		return append(argv[:1], "--posix", "-c", line), env, nil
	case "nu.exe":
		if !nuRunsJobs(path) {
			return argv, env, errShellUnsupported
		}
		return append(argv[:1], "--execute", nuJob("", j.argv, j.vars)), env, nil
	}
	kind := shellKind(path)
	if kind != "zsh" && kind != "bash" && kind != "fish" && (kind != "nu" || !nuRunsJobs(path)) {
		return argv, env, errShellUnsupported
	}
	if err := os.MkdirAll(j.root, 0o700); err != nil {
		return argv, env, err
	}
	dir, err := os.MkdirTemp(j.root, "resume-job-")
	if err != nil {
		return argv, env, err
	}
	write := func(name, text string) {
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600)
		}
	}
	write("argv", nulTerminated(j.argv))
	if len(j.vars) > 0 {
		vars := j.vars
		if kind == "fish" {
			vars = nil
			for _, kv := range j.vars {
				k, v, _ := strings.Cut(kv, "=")
				vars = append(vars, k, v)
			}
		}
		write("vars", nulTerminated(vars))
	}
	login := strings.HasPrefix(argv[0], "-")
	switch kind {
	case "zsh":
		if old, ok := lookup(env, "ZDOTDIR"); ok {
			write("zdotdir", old+"\x00")
		}
		write(".zshenv", zshJob)
		env = setEnv(env, "ZDOTDIR", dir)
	case "bash":
		if login {
			// The job reads the profile, as bash itself reads no --rcfile
			// as a login shell.
			write("login", "")
			argv[0] = strings.TrimPrefix(argv[0], "-")
		}
		write("rc", bashJob)
		argv = append(argv, "--rcfile", filepath.Join(dir, "rc"))
	case "fish":
		write("job.fish", fishJob(len(j.vars)))
		argv = append(argv, "-C", "builtin source "+fishQuote(filepath.Join(dir, "job.fish"))+" "+fishQuote(dir))
	case "nu":
		write("job.nu", nuJob(dir, j.argv, j.vars))
		argv = append(argv, "--execute", "source "+nuQuote(filepath.Join(dir, "job.nu")))
	}
	if err != nil {
		os.RemoveAll(dir)
	}
	return argv, env, err
}

func nulTerminated(words []string) string {
	var b strings.Builder
	for _, w := range words {
		b.WriteString(w + "\x00")
	}
	return b.String()
}

// lookup is the variable name in env, in any case on Windows.
func lookup(env []string, name string) (string, bool) {
	for _, kv := range env {
		if k, v, _ := strings.Cut(kv, "="); k == name || runtime.GOOS == "windows" && strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

func setEnv(env []string, name, value string) []string {
	env = slices.DeleteFunc(slices.Clone(env), func(kv string) bool { return strings.HasPrefix(kv, name+"=") })
	return append(env, name+"="+value)
}

// fishQuote quotes s for fish: in single quotes, its \ and ' escaped.
func fishQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// zshJob is the .zshenv of a zsh job, whose ZDOTDIR is the job's
// directory: it takes the job's command, puts ZDOTDIR back for the
// user's own startup files, which it then reads, and schedules the job
// for the first prompt, which zsh runs once those files and the prompt's
// precmd hooks have run.
const zshJob = `__gorex_resume() {
  \builtin \emulate -L zsh
  builtin local gorex_line=${(j: :)${(q-)__gorex_argv[@]}} gorex_f gorex_s
  # The program runs as one typed at the prompt: preexec hooks first.
  for gorex_f in preexec "${preexec_functions[@]}"; do
    (( ${+functions[$gorex_f]} )) && "$gorex_f" "$gorex_line" "$gorex_line" "$gorex_line"
  done
  if (( $#__gorex_vars )); then
    ( \builtin \trap - DEBUG; \builtin \export "${__gorex_vars[@]}"; \builtin \exec \command -- "${__gorex_argv[@]}" )
  else
    \command -- "${__gorex_argv[@]}"
  fi
  gorex_s=$?
  builtin unset __gorex_argv __gorex_vars
  builtin unfunction __gorex_resume
  # Then the prompt's hooks again, to see how it ended.
  for gorex_f in precmd "${precmd_functions[@]}"; do
    (( ${+functions[$gorex_f]} )) && { () { builtin return $1; } $gorex_s; "$gorex_f"; }
  done
  builtin zle && builtin zle .reset-prompt
  builtin return $gorex_s
}
\builtin \emulate zsh -o no_aliases -c '() {
  builtin local gorex_dir=$ZDOTDIR
  builtin local -a gorex_old
  builtin typeset -ga __gorex_argv __gorex_vars
  if [[ -o interactive && -r $gorex_dir/argv ]]; then
    __gorex_argv=("${(@ps:\0:)$(<"$gorex_dir/argv")}")
    __gorex_argv[-1]=()
  fi
  if [[ -o interactive && -r $gorex_dir/vars ]]; then
    __gorex_vars=("${(@ps:\0:)$(<"$gorex_dir/vars")}")
    __gorex_vars[-1]=()
  fi
  if [[ -r $gorex_dir/zdotdir ]]; then
    gorex_old=("${(@ps:\0:)$(<"$gorex_dir/zdotdir")}")
    builtin export ZDOTDIR=$gorex_old[1]
  else
    builtin unset ZDOTDIR
  fi
  [[ -o interactive ]] && \command rm -rf -- "$gorex_dir" 2>/dev/null
  if (( $#__gorex_argv )) && builtin zmodload zsh/sched 2>/dev/null; then
    builtin sched +0 __gorex_resume
  else
    builtin unset __gorex_argv __gorex_vars
    builtin unfunction __gorex_resume
  fi
}'
[[ -r "${ZDOTDIR-$HOME}/.zshenv" ]] && \builtin \source "${ZDOTDIR-$HOME}/.zshenv"
`

// bashJob is the --rcfile of a bash job: it reads the user's startup
// files, as bash would have, takes the job's command, and adds itself
// last to PROMPT_COMMAND, so that the program starts after the first
// prompt's other hooks, which run again once it has ended, to see how.
const bashJob = `{
  if [[ -e ${BASH_SOURCE[0]%/*}/login ]]; then
    [[ -r /etc/profile ]] && . /etc/profile
    if [[ -r ~/.bash_profile ]]; then
      . ~/.bash_profile
    elif [[ -r ~/.bash_login ]]; then
      . ~/.bash_login
    elif [[ -r ~/.profile ]]; then
      . ~/.profile
    fi
  else
    [[ -r ~/.bashrc ]] && . ~/.bashrc
  fi
  __gorex_d=${BASH_SOURCE[0]%/*}
  __gorex_argv=() __gorex_vars=()
  if [[ -r $__gorex_d/argv ]]; then
    while IFS= builtin read -r -d '' __gorex_v; do __gorex_argv+=("$__gorex_v"); done < "$__gorex_d/argv"
  fi
  if [[ -r $__gorex_d/vars ]]; then
    while IFS= builtin read -r -d '' __gorex_v; do __gorex_vars+=("$__gorex_v"); done < "$__gorex_d/vars"
  fi
  [[ $__gorex_d == /*/resume-job-* ]] && builtin command rm -rf -- "$__gorex_d" 2>/dev/null
  builtin unset __gorex_d __gorex_v
  if (( ${#__gorex_argv[@]} )); then
    __gorex_resume() {
      builtin local gorex_s gorex_pc
      # Out of PROMPT_COMMAND, what came before it stays.
      if [[ $(builtin declare -p PROMPT_COMMAND 2>/dev/null) == "declare -a"* ]]; then
        builtin unset 'PROMPT_COMMAND[${#PROMPT_COMMAND[@]}-1]'
        gorex_pc=$(builtin printf '%s\n' "${PROMPT_COMMAND[@]}")
      else
        PROMPT_COMMAND=${PROMPT_COMMAND%$'\n'__gorex_resume}
        [[ $PROMPT_COMMAND == __gorex_resume ]] && builtin unset PROMPT_COMMAND
        gorex_pc=${PROMPT_COMMAND-}
      fi
      builtin unset -f __gorex_resume
      ( builtin trap - DEBUG; (( ${#__gorex_vars[@]} )) && builtin export -- "${__gorex_vars[@]}"; builtin exec -- "${__gorex_argv[@]}" )
      gorex_s=$?
      builtin unset __gorex_argv __gorex_vars
      (( gorex_s > 128 )) && builtin jobs -ns
      __gorex_status() { builtin unset -f __gorex_status; builtin return "$1"; }
      __gorex_status "$gorex_s"
      builtin eval "$gorex_pc"
      builtin return "$gorex_s"
    }
    if [[ $(builtin declare -p PROMPT_COMMAND 2>/dev/null) == "declare -a"* ]]; then
      PROMPT_COMMAND+=(__gorex_resume)
    else
      PROMPT_COMMAND=${PROMPT_COMMAND:+$PROMPT_COMMAND$'\n'}__gorex_resume
    fi
  else
    builtin unset __gorex_argv __gorex_vars
  fi
}
`

// fishJob is the job.fish of a fish job with n variables, which fish
// sources once its startup files have run, the job's directory its
// argument: the first prompt's hooks, then the program as a job, then
// fish_postexec, as for a command the user typed.
func fishJob(n int) string {
	var vars strings.Builder
	for i := range n {
		fmt.Fprintf(&vars, "    set -lx -- $gorex_vars[%d..%d]\n", 2*i+1, 2*i+2)
	}
	return `builtin set -l gorex_argv (builtin string split0 <$argv[1]/argv)
builtin set -l gorex_vars
builtin test -r $argv[1]/vars; and builtin set gorex_vars (builtin string split0 <$argv[1]/vars)
command rm -rf -- $argv[1] 2>/dev/null
if builtin set -q gorex_argv[1]
  builtin emit fish_prompt
  builtin set -l gorex_mode interactive
  builtin status is-full-job-control; and builtin set gorex_mode full
  builtin status is-no-job-control; and builtin set gorex_mode none
  builtin set -l gorex_line (builtin string escape -- $gorex_argv | builtin string join ' ')
  builtin emit fish_preexec $gorex_line
  builtin status job-control full
  begin
` + vars.String() + `    command $gorex_argv
  end
  builtin set -l gorex_status $status
  builtin status job-control $gorex_mode
  builtin emit fish_postexec $gorex_line
end
`
}

// nuHooks are the closures a nushell job and its probe share: flat
// flattens a list of hooks, and wrap makes a hook one that runs as
// nushell itself would run it, as Rex's do.
const nuHooks = `let flat = {|l|
mut t = [$l]; mut o = []
while not ($t | is-empty) {
let x = $t.0; $t = ($t | skip 1)
match ($x | describe -d).type { list => { $t = $x ++ $t }, nothing => {}, _ => { $o = $o ++ [$x] } }
}
$o
}
let wrap = {|x, k|
let r = if ($x | describe -d).type == record { $x } else { {code: $x} }
let c = $r.condition?; let f = $r.code?
let args = {|| if $k == null { [] } else { [null ($env | get $k)] } }
let s = if ($f | describe -d).type != string { null } else if $k == null { $f } else {
"let before = null; let after = $env." + ($k | to nuon) + "\n" + $f
}
{
condition: {|| ($k == null or $k in $env) and (try {
($c == null or (do --env $c ...(do $args))) and ($s == null or ($s | nu-check --debug))
} catch {|e| print --stderr $e.rendered; false }) }
code: (if $s != null { $s } else { {||
try { do --env $f ...(do $args) } catch {|e| if $e.exit_code? == null { print --stderr $e.rendered } }
} })
}
}
`

// nuHookProbe runs its arguments as nuTrampoline does, once the hooks of
// a first prompt have run: only a nushell that runs them runs a job.
const nuHookProbe = `def --env --wrapped main [_, p: string, ...a: string] {
let p = ($p | str substring --utf-8-bytes 1..); let a = ($a | str substring --utf-8-bytes 1..)
` + nuProbeRun + `
}`

// nuProbeRun runs $p with the arguments $a once the hooks of a first
// prompt have run.
const nuProbeRun = `$env.config.hooks.pre_prompt = ['print --no-newline "rex-nu-hook "']
do --env {|run|
let h = $env.config.hooks
` + nuHooks + `mut l = []
for k in ($h.env_change? | default {} | columns) {
for x in (do $flat ($h.env_change | get $k)) { $l = $l ++ [(do $wrap $x $k)] }
}
for x in (do $flat $h.pre_prompt?) { $l = $l ++ [(do $wrap $x null)] }
let d = $h.display_output?
$env.config.hooks.display_output = [{|| $env.config.hooks.display_output = $d }] ++ $l ++ [$run]
} {|| exec $p ...$a }`

// nuJobRunners holds, by nushell's path, whether it runs nuHookProbe,
// probed once as Rex does: nushell before 0.115 runs no hook there. On
// Windows, as in Rex, the probe takes its arguments in the script, which
// nushell 0.114 runs too.
var nuJobRunners sync.Map

// nuRunsJobs says whether the nushell sh runs a job.
func nuRunsJobs(sh string) bool {
	runs, probed := nuJobRunners.Load(sh)
	if !probed {
		// A nushell that hangs fails the probe rather than holding up the block.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		args, want := []string{"--commands", nuHookProbe, "--", "x/bin/echo", "xrex-nu-probe", "x*"}, "rex-nu-hook rex-nu-probe *\n"
		if runtime.GOOS == "windows" {
			cmd := nuString(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"))
			args = []string{"--commands", "do --env {|p, a|\n" + nuProbeRun + "\n} " + cmd + " " + nuList([]string{"/d", "/c", "echo", "rex-nu-probe", "*"})}
			want = "rex-nu-hook rex-nu-probe *\r\n"
		}
		probe := exec.CommandContext(ctx, sh, append([]string{"--no-config-file", "--no-std-lib"}, args...)...)
		// A known difference: Rex 1.1.0-preview.3 opens a console window here.
		noWindow(probe)
		out, err := probe.Output()
		cancel()
		runs = err == nil && string(out) == want
		nuJobRunners.Store(sh, runs)
	}
	return runs.(bool)
}

// nuJob is the job.nu of a nushell job in dir that runs argv with vars,
// which nushell sources once its startup files have run, or with no dir
// the script nushell runs from its command line: it puts itself
// in the first prompt's pre_prompt hooks, after the others and the
// pre_execution hooks, then runs them again once the program has ended,
// as for a command the user typed.
func nuJob(dir string, argv, vars []string) string {
	params, run := "", "let s = try { run-external $n ...$a; 0 } catch {|e|\n"
	var kv []string
	if len(vars) > 0 {
		params = ", v"
		run = `let s = try {
with-env ($v | chunks 2 | reduce --fold {} {|kv, r| $r | upsert $kv.0 $kv.1 }) {
run-external $n ...$a; null
}
0
} catch {|e|
`
		for _, v := range vars {
			k, v, _ := strings.Cut(v, "=")
			kv = append(kv, k, v)
		}
	}
	line := "^" + nuWord(argv[0])
	for _, w := range argv[1:] {
		line += " " + nuWord(w)
	}
	args := nuString(dir) + " " + nuString(argv[0]) + " " + nuList(argv[1:]) + " " + nuString(line)
	if len(vars) > 0 {
		args += " " + nuList(kv)
	}
	rm := "try { ^rm -rf -- $d } catch {|e| print --stderr $e.rendered }\n"
	if dir == "" {
		rm = ""
	}
	return "do --env {|d, n, a, line" + params + "|\n" + nuHooks + `let h = $env.config.hooks
let o = $h.pre_prompt?
let pre = (do $flat $o | each {|x| do $wrap $x null })
let exe = (do $flat $h.pre_execution? | each {|x| do $wrap $x null })
let edit = if ($exe | is-empty) { [] } else { [{|| commandline edit --replace $line }] }
let run = {||
if ($exe | is-not-empty) { commandline edit --replace '' }
` + rm + `sleep 10ms
let t = (date now)
` + run + `if $e.exit_code? != null { $e.exit_code } else {
print --stderr $"Error: ($e.details?.labels?.0?.text? | default $e.msg)"; 1
}
}
$env.CMD_DURATION_MS = (((date now) - $t) / 1ms | math floor | into string)
$env.LAST_EXIT_CODE = $s
sleep 10ms
}
$env.config.hooks.pre_prompt = (
[{|| $env.config.hooks.pre_prompt = $o }] ++ $pre ++ $edit ++ $exe ++ [$run] ++ $pre
)
} ` + args + "\n"
}

// nuString is s as a nushell string, as Rex writes it: everything but
// ASCII letters and digits escaped.
func nuString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		if 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, `\u{%x}`, r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func nuList(words []string) string {
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = nuString(w)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// nuQuote quotes s for nushell as Rex does: in single quotes, unless it
// holds one or an ASCII control character, which single quotes cannot.
func nuQuote(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return r == '\'' || r < ' ' || r == 0x7f }) {
		return nuString(s)
	}
	return "'" + s + "'"
}

// nuWord is s as a word of a nushell command line, as Rex writes it:
// bare when nushell reads nothing in it.
func nuWord(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789%+,-./:=@_") == "" {
		return s
	}
	return nuQuote(s)
}

// msysBash says whether the bash.exe at path is an MSYS bash, as Git
// Bash's is: beside msys-2.0.dll, or Git's launcher above it.
func msysBash(path string) bool {
	dir := filepath.Dir(path)
	for _, dll := range []string{filepath.Join(dir, "msys-2.0.dll"), filepath.Join(dir, "..", "usr", "bin", "msys-2.0.dll")} {
		if _, err := os.Stat(dll); err == nil {
			return true
		}
	}
	return false
}

// gitBashJob is the -c script of an MSYS bash that runs argv with vars:
// an interactive bash reads the user's startup files, runs the prompt's
// hooks and becomes the program, and once that has ended the user's
// shell starts. As in Rex, an argument or variable MSYS could rewrite on
// its way to a Windows program is unsupported: one with a / or \ (a
// variable only with a /), and PATH.
func gitBashJob(argv, vars []string) (string, error) {
	if slices.ContainsFunc(argv[1:], func(w string) bool { return strings.ContainsAny(w, `/\`) }) {
		return "", errShellUnsupported
	}
	if slices.ContainsFunc(vars, func(kv string) bool {
		k, v, _ := strings.Cut(kv, "=")
		return strings.EqualFold(k, "PATH") || strings.Contains(v, "/")
	}) {
		return "", errEnvUnsupported
	}
	words := []string{bashBytes(gitBashRun), "gorex-resume", strconv.Itoa(len(vars))}
	for _, w := range append(slices.Clone(vars), argv...) {
		words = append(words, bashBytes(w))
	}
	// Ctrl+C stops the program, not this shell, which then starts the user's.
	return "trap : INT; /usr/bin/bash +m -ic " + strings.Join(words, " ") + "; exec /usr/bin/bash", nil
}

// gitBashRun is the script of gitBashJob's interactive bash, given the
// number of variables, the variables and the command.
const gitBashRun = `__gorex_hooks() {
  builtin local c
  if (( BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 501 )); then
    for c in "${PROMPT_COMMAND[@]}"; do builtin eval "$c"; done
  else
    builtin eval "${PROMPT_COMMAND-}"
  fi
}
__gorex_hooks
builtin unset -f __gorex_hooks
__gorex_n=$1
builtin shift
while (( __gorex_n-- > 0 )); do
  builtin export -- "$1"
  builtin shift
done
builtin unset __gorex_n
builtin exec -- "$@"
`

// bashBytes is s as a word of bash's command line, each byte a \x escape
// in bash's ANSI-C quotes, which MSYS reads from a Windows command line
// unchanged.
func bashBytes(s string) string {
	var b strings.Builder
	b.WriteString("$'")
	for i := range len(s) {
		fmt.Fprintf(&b, `\x%02x`, s[i])
	}
	b.WriteString("'")
	return b.String()
}

// rawLine starts an argv's one word that is a whole Windows command line,
// written as is: cmd.exe reads its own, which no argv quoting gives.
const rawLine = "\x00"

// powershellJob is the -EncodedCommand of a PowerShell job that runs argv
// with vars: it finds the program as PowerShell would, in the PATH vars
// keep when they keep one, starts it with the arguments it was given,
// through cmd.exe for a batch file, and waits for it, as Rex's does.
func powershellJob(argv, vars []string) string {
	text := func(s string) string { return "(decode '" + base64.StdEncoding.EncodeToString([]byte(s)) + "')" }
	exe := make([]string, len(argv)-1)
	bat := ""
	for i, w := range argv[1:] {
		exe[i] = winArg(w)
		bat += " " + batArg(w)
	}
	batText := text(bat)
	if slices.ContainsFunc(argv[1:], func(w string) bool { return strings.ContainsAny(w, "\r\n") }) {
		// No quoting gets a line break to a batch file.
		batText = "$null"
	}
	path, kept := "$null", make([]string, len(vars))
	for i, kv := range vars {
		kept[i] = text(kv)
		if k, v, _ := strings.Cut(kv, "="); strings.EqualFold(k, "PATH") {
			path = text(v)
		}
	}
	script := "& {\nfunction decode($s) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) }\n" +
		"$name = " + text(argv[0]) + "\n$exeArgs = " + text(strings.Join(exe, " ")) + "\n$batArgs = " + batText +
		"\n$vars = @(" + strings.Join(kept, ", ") + ")\n$path = " + path + "\n" + psJob + "}"
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// psJob is the body of a PowerShell job, given $name, $exeArgs, $batArgs
// ($null when a batch file cannot take them), $vars and $path ($null
// unless kept).
const psJob = `$shellPath = $env:PATH
if ($null -ne $path) { $env:PATH = $path }
try { $found = $ExecutionContext.InvokeCommand.GetCommand($name, 'Application') } finally { $env:PATH = $shellPath }
if ($null -eq $found) {
$Host.UI.WriteErrorLine("${name}: no such program")
return
}
$file = $found.Path
$start = New-Object System.Diagnostics.ProcessStartInfo
$start.UseShellExecute = $false
$start.WorkingDirectory = (Get-Location -PSProvider FileSystem).ProviderPath
foreach ($kv in $vars) {
$k, $v = $kv -split '=', 2
$start.EnvironmentVariables[$k] = $v
}
$ext = [IO.Path]::GetExtension($file)
if ($ext -in '.exe', '.com') {
$start.FileName = $file
$start.Arguments = $exeArgs
} elseif ($ext -in '.bat', '.cmd') {
if ($null -eq $batArgs) {
$Host.UI.WriteErrorLine("${file}: a batch file cannot take these arguments unchanged")
return
}
# cmd /c takes the line between its first and last quotes as it is.
$start.FileName = [IO.Path]::Combine([Environment]::SystemDirectory, 'cmd.exe')
$start.Arguments = '/d /e:on /v:off /c ""' + $file.Replace('%', '%%cd:~,%') + '"' + $batArgs + '"'
} else {
$Host.UI.WriteErrorLine("${file}: not a program that can be run")
return
}
# Ctrl+C, which reaches the program too, cannot stop a finally block: PowerShell waits.
try {} finally {
try {
$p = [Diagnostics.Process]::Start($start)
$p.WaitForExit()
$global:LASTEXITCODE = $p.ExitCode
$p.Dispose()
} catch {
$Host.UI.WriteErrorLine("${file}: " + $_.Exception.Message)
}
}
`

// cmdJob is the command line of a cmd.exe at path that runs argv with
// vars, as Rex's: /k runs it as a command typed at the prompt, under a
// cmd.exe of its own that sets the variables first when there are any.
// A word cmd.exe would read something in is unsupported, as a variable
// it cannot set unchanged is; % is written so that cmd.exe reads it as %.
func cmdJob(path string, argv, vars []string) (string, error) {
	words := make([]string, len(argv))
	for i, w := range argv {
		if strings.ContainsAny(w, "!&()<>^|") || strings.ContainsFunc(w, func(r rune) bool { return r != '\t' && unicode.IsControl(r) }) {
			return "", errShellUnsupported
		}
		words[i] = cmdPercent(winArg(w))
	}
	line := filepath.Base(path) + "/k@"
	if strings.HasPrefix(words[0], `"`) {
		line += " " // as Rex's
	}
	if len(vars) > 0 {
		if strings.ContainsAny(path, " \t\"!%&()<>^|") {
			return "", errEnvUnsupported
		}
		sets := make([]string, len(vars))
		for i, kv := range vars {
			if strings.ContainsAny(kv, "!\"") || strings.ContainsFunc(kv, unicode.IsControl) {
				return "", errEnvUnsupported
			}
			// Read twice: by this cmd.exe's /k, then by the one it starts.
			sets[i] = "set " + cmdEscape(cmdEscape(kv))
		}
		line += path + " /d /c " + strings.Join(sets, "^&") + "^& "
	}
	return line + strings.Join(words, " "), nil
}

// cmdEscape escapes s for a cmd.exe command line: its operators with ^.
func cmdEscape(s string) string {
	return cmdPercent(strings.NewReplacer("^", "^^", "&", "^&", "|", "^|", "<", "^<", ">", "^>", "(", "^(", ")", "^)").Replace(s))
}

// cmdPercent writes each % of s as %%cd:~,%, a % then an empty variable
// expansion, which cmd.exe reads as % even in a line it expands.
func cmdPercent(s string) string { return strings.ReplaceAll(s, "%", "%%cd:~,%") }

// winArg quotes s as a word of a Windows command line, as
// syscall.EscapeArg does, though Rex quotes a word with a newline, \v or
// \r too.
func winArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\n\v\r\"\\") {
		return s
	}
	quote := strings.ContainsAny(s, " \t\n\v\r")
	return quoted(s, quote, `\"`)
}

// batArg quotes s as a word of a batch file's arguments, as Rex does:
// bare only when cmd.exe reads nothing in it and it ends with no \,
// else in quotes, a " doubled.
func batArg(s string) string {
	if s != "" && !strings.HasSuffix(s, `\`) && !strings.ContainsAny(s, " \"%!&'(),;<=>[]^`{|}~") &&
		!strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}
	return cmdPercent(quoted(s, true, `""`))
}

// quoted is s with the backslashes before each " doubled and the " as
// quote writes it, in quotes when inQuotes, its last backslashes then
// doubled too.
func quoted(s string, inQuotes bool, quote string) string {
	var b strings.Builder
	if inQuotes {
		b.WriteByte('"')
	}
	slashes := 0
	for _, r := range s {
		switch r {
		case '\\':
			slashes++
			b.WriteRune(r)
			continue
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes) + quote)
		default:
			b.WriteRune(r)
		}
		slashes = 0
	}
	if inQuotes {
		b.WriteString(strings.Repeat(`\`, slashes) + `"`)
	}
	return b.String()
}
