package main

import (
	"embed"
	"path"
	"strings"

	"github.com/egoist/mygo/ui"
)

// assets are the app's icons: Lucide-style glyphs and the Simple Icons
// brand logos (CC0) that programs show.
//
//go:embed assets/icons/*.svg assets/brands/*.svg
var assets embed.FS

// svgs caches icons by name; only the UI thread reads and writes it.
var svgs = map[string]*ui.SVG{}

// icon is the icon named, "brand:<name>" for a brand's logo. A name with
// no file is a mistake in the code, so it panics.
func icon(name string) *ui.SVG {
	if s, ok := svgs[name]; ok {
		return s
	}
	file := "assets/icons/" + name + ".svg"
	if b, ok := strings.CutPrefix(name, "brand:"); ok {
		file = "assets/brands/" + b + ".svg"
	}
	data, err := assets.ReadFile(file)
	if err != nil {
		panic(err)
	}
	s := ui.MustParseSVG(data)
	svgs[name] = s
	return s
}

// program is how a program shows: its name, the glyph its pane header
// draws in the text colour, and the tile its tab shows.
type program struct {
	Name  string
	Glyph string
	// TileBg and TileFg are the tile's fill and its glyph's colour, and
	// TileGlyph its glyph when not Glyph.
	TileBg    ui.Color
	TileFg    ui.Color
	TileGlyph string
	// TileBorder outlines a tile too light to stand out without one.
	TileBorder bool
	// Shell is a shell, which sits at its prompt when nothing runs.
	Shell bool
}

// shellTile is how a shell shows when it has no brand of its own.
var shellTile = program{Glyph: "square-terminal", TileGlyph: "terminal", TileBg: ui.Hex("#1d2420"), TileFg: ui.Hex("#5fd38d"), Shell: true}

// brandProgram shows a program by its Simple Icons logo on the brand's
// colour, the glyph dark on a light colour and white otherwise.
func brandProgram(name, logo, hex string) program {
	bg := ui.Hex(hex)
	// ITU-R BT.601 luma: above about 3/4 white reads poorly.
	light := 0.299*float32(bg.R)+0.587*float32(bg.G)+0.114*float32(bg.B) > 186
	fg := ui.Hex("#ffffff")
	if light {
		fg = ui.Hex("#1a1a1a")
	}
	return program{Name: name, Glyph: "brand:" + logo, TileBg: bg, TileFg: fg, TileBorder: light}
}

// brandShell is a shell shown by its brand.
func brandShell(name, logo, hex string) program {
	p := brandProgram(name, logo, hex)
	p.Shell = true
	return p
}

// programs are the programs with a look of their own, by the lower-case
// name of the executable that runs them; colours are Simple Icons'.
// The Anthropic logo has no executable of its own: Claude Code is claude.
var programs = map[string]program{
	"bun":          brandProgram("Bun", "bun", "#000000"),
	"bunx":         brandProgram("Bun", "bun", "#000000"),
	"claude":       brandProgram("Claude Code", "claude", "#D97757"),
	"deno":         brandProgram("Deno", "deno", "#70FFAF"),
	"docker":       brandProgram("Docker", "docker", "#2496ED"),
	"git":          brandProgram("Git", "git", "#F05032"),
	"lazygit":      brandProgram("Git Changes", "git", "#F05032"),
	"bash":         brandShell("bash", "gnubash", "#4EAA25"),
	"emacs":        brandProgram("Emacs", "gnuemacs", "#7F5AB6"),
	"emacsclient":  brandProgram("Emacs", "gnuemacs", "#7F5AB6"),
	"go":           brandProgram("Go", "go", "#00ADD8"),
	"hx":           brandProgram("Helix", "helix", "#281733"),
	"helix":        brandProgram("Helix", "helix", "#281733"),
	"htop":         brandProgram("htop", "htop", "#009020"),
	"kotlin":       brandProgram("Kotlin", "kotlin", "#7F52FF"),
	"kotlinc":      brandProgram("Kotlin", "kotlin", "#7F52FF"),
	"lua":          brandProgram("Lua", "lua", "#2C2D72"),
	"luajit":       brandProgram("Lua", "lua", "#2C2D72"),
	"mysql":        brandProgram("MySQL", "mysql", "#4479A1"),
	"nvim":         brandProgram("Neovim", "neovim", "#57A143"),
	"node":         brandProgram("Node", "nodedotjs", "#5FA04E"),
	"nodejs":       brandProgram("Node", "nodedotjs", "#5FA04E"),
	"npm":          brandProgram("npm", "npm", "#CB3837"),
	"npx":          brandProgram("npm", "npm", "#CB3837"),
	"codex":        brandProgram("Codex", "openai", "#412991"),
	"openai":       brandProgram("OpenAI", "openai", "#412991"),
	"php":          brandProgram("PHP", "php", "#777BB4"),
	"pnpm":         brandProgram("pnpm", "pnpm", "#F69220"),
	"pnpx":         brandProgram("pnpm", "pnpm", "#F69220"),
	"psql":         brandProgram("PostgreSQL", "postgresql", "#4169E1"),
	"postgres":     brandProgram("PostgreSQL", "postgresql", "#4169E1"),
	"python":       brandProgram("Python", "python", "#3776AB"),
	"redis-cli":    brandProgram("Redis", "redis", "#FF4438"),
	"redis-server": brandProgram("Redis", "redis", "#FF4438"),
	"ruby":         brandProgram("Ruby", "ruby", "#CC342D"),
	"irb":          brandProgram("Ruby", "ruby", "#CC342D"),
	"cargo":        brandProgram("Cargo", "rust", "#000000"),
	"rustc":        brandProgram("Rust", "rust", "#000000"),
	"swift":        brandProgram("Swift", "swift", "#F05138"),
	"tmux":         brandProgram("tmux", "tmux", "#1BB91F"),
	"vim":          brandProgram("Vim", "vim", "#019733"),
	"yarn":         brandProgram("Yarn", "yarn", "#2C8EBB"),
	"zsh":          brandShell("zsh", "zsh", "#F15A24"),
}

// shells are the shells without a brand logo, by their executables.
var shells = map[string]bool{
	"sh": true, "dash": true, "fish": true, "nu": true, "pwsh": true, "powershell": true, "cmd": true,
	"elvish": true, "xonsh": true, "ksh": true, "csh": true, "tcsh": true,
}

func init() {
	programs["python3"] = programs["python"]
	programs["ipython"] = programs["python"]
	programs["vi"] = programs["vim"]
	programs["view"] = programs["vim"]
	programs["less"] = program{Name: "Pager", Glyph: "file-code", TileBg: ui.Hex("#475569"), TileFg: ui.Hex("#ffffff")}
	programs["man"] = programs["less"]
}

// programOf is how the program named, or at the path, shows.
func programOf(name string) program {
	// A login shell's name starts with a dash.
	name = strings.TrimPrefix(path.Base(name), "-")
	if p, ok := programs[strings.ToLower(name)]; ok {
		return p
	}
	if shells[name] {
		p := shellTile
		p.Name = name
		return p
	}
	return program{Name: name, Glyph: "square-terminal", TileGlyph: "terminal", TileBg: hashColor(name), TileFg: ui.Hex("#ffffff")}
}

// hashColor is a colour for a name that stays the same from run to run.
func hashColor(s string) ui.Color {
	palette := [...]string{"#6d5bd0", "#2f80ed", "#0f9d8a", "#d9822b", "#c2417d", "#3a7d44", "#8a5a44", "#4e5d94"}
	h := uint32(2166136261) // FNV-1a, 32-bit
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return ui.Hex(palette[h%uint32(len(palette))])
}
