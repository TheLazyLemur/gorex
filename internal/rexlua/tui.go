package rexlua

import (
	"fmt"
	"math"
	"slices"
	"strconv"

	lua "github.com/yuin/gopher-lua"

	"gorex/internal/tui"
)

// rex.tui.style{ ... } makes a style, which called with text makes a span,
// and draw's frame puts text and spans on the block's screen. The words for
// a mistake are Rex 1.1.0-preview.2's.

func init() {
	bodies["rex.tui.style"] = (*run).tuiStyle
	for _, name := range []string{"field", "text_view"} {
		bodies["rex.tui."+name] = func(_ *run, L *lua.LState) int { return noWidget(L, "rex.tui."+name) }
	}
}

// noWidget refuses one of Rex's ready-made parts of a screen.
// shortcut: Rex's lists, text fields, key hints and scrolled texts are left out; add them when a module needs one.
func noWidget(L *lua.LState, name string) int {
	L.RaiseError("%s: this version of GoRex does not have it yet. Draw it with frame:print and frame:fill", name)
	return 0
}

// styleFields are the fields of rex.tui.style that are true or false.
var styleFields = map[string]func(*tui.Style) *bool{
	"bold":          func(s *tui.Style) *bool { return &s.Bold },
	"dim":           func(s *tui.Style) *bool { return &s.Dim },
	"italic":        func(s *tui.Style) *bool { return &s.Italic },
	"reverse":       func(s *tui.Style) *bool { return &s.Reverse },
	"strikethrough": func(s *tui.Style) *bool { return &s.Strike },
}

func (r *run) tuiStyle(L *lua.LState) int {
	const fn = "rex.tui.style"
	t, ok := L.Get(1).(*lua.LTable)
	if !ok {
		L.RaiseError("%s: takes a table of fields, as rex.tui.style{ bold = true }, got %s", fn, L.Get(1).Type())
	}
	var s tui.Style
	r.unknownFields(L, fn, t, "fg", "bg", "bold", "dim", "italic", "reverse", "strikethrough", "underline", "link")
	var err error
	if s.FG, err = shade("fg", t.RawGetString("fg")); err == nil {
		s.BG, err = shade("bg", t.RawGetString("bg"))
	}
	for _, name := range []string{"bold", "dim", "italic", "reverse", "strikethrough"} {
		switch v := t.RawGetString(name).(type) {
		case *lua.LNilType:
		case lua.LBool:
			*styleFields[name](&s) = bool(v)
		default:
			if err == nil {
				err = fmt.Errorf("%s must be true or false, got %s", name, v.Type())
			}
		}
	}
	if err == nil {
		s.Underline, err = underline(t.RawGetString("underline"))
	}
	switch v := t.RawGetString("link").(type) {
	case *lua.LNilType:
	case lua.LString:
		s.Link = string(v)
	default:
		if err == nil {
			err = fmt.Errorf("link must be a string, got %s", v.Type())
		}
	}
	if err != nil {
		L.RaiseError("%s: %v", fn, err)
	}
	L.Push(styleValue(L, s))
	return 1
}

func underline(v lua.LValue) (uint8, error) {
	switch v := v.(type) {
	case *lua.LNilType:
		return 0, nil
	case lua.LBool:
		if v {
			return 1, nil
		}
		return 0, nil
	case lua.LString:
		if i := slices.Index(tui.Underlines, string(v)); i >= 0 {
			return uint8(i), nil
		}
		return 0, fmt.Errorf(`underline must be true or one of "single", "double", "curly", "dotted", "dashed" or "none", got %q`, string(v))
	}
	return 0, fmt.Errorf("underline must be true or the name of a shape, got %s", v.Type())
}

// shade is the colour a style's field name gives, alike on a light and a
// dark background, or one for each.
func shade(name string, v lua.LValue) (tui.Shade, error) { return shadeIn(name, v, 0) }

func shadeIn(name string, v lua.LValue, depth int) (tui.Shade, error) {
	t, ok := v.(*lua.LTable)
	if !ok || depth == 8 { // such as a table that holds itself
		c, err := color(name, v)
		return tui.Shade{Light: c, Dark: c}, err
	}
	light, dark := t.RawGetString("light"), t.RawGetString("dark")
	if light == lua.LNil || dark == lua.LNil {
		return tui.Shade{}, fmt.Errorf("%s must have both light and dark", name)
	}
	l, err := shadeIn(name+".light", light, depth+1)
	if err != nil {
		return tui.Shade{}, err
	}
	d, err := shadeIn(name+".dark", dark, depth+1)
	return tui.Shade{Light: l.Light, Dark: d.Dark}, err
}

func color(name string, v lua.LValue) (tui.Color, error) {
	got := v.Type().String()
	switch v := v.(type) {
	case *lua.LNilType:
		return 0, nil
	case lua.LNumber:
		if f := float64(v); f != math.Trunc(f) || f < 0 || f > 255 {
			return 0, fmt.Errorf("%s must be a whole number from 0 to 255, got %v", name, v)
		}
		return tui.Indexed(uint8(v)), nil
	case lua.LString:
		c, ok, err := tui.ParseColor(string(v))
		if err != nil {
			return 0, fmt.Errorf("%s: %w", name, err)
		}
		if ok {
			return c, nil
		}
		got = strconv.Quote(string(v))
	}
	return 0, fmt.Errorf(`%s must be a color name such as "red", a number from 0 to 255, "#rrggbb", or { light = color, dark = color }, got %s`, name, got)
}

func styleValue(L *lua.LState, s tui.Style) *lua.LUserData {
	meta := L.NewTypeMetatable("rex.tui.style")
	if meta.RawGetString("__index") == lua.LNil {
		over := L.NewFunction(func(L *lua.LState) int {
			s, ok := styleOf(L.Get(1))
			if !ok {
				L.RaiseError("style:over: call it with a colon, as style:over(base)")
			}
			base, ok := styleOf(L.Get(2))
			if !ok {
				L.RaiseError("style:over: base must be a style from rex.tui.style, got %s", L.Get(2).Type())
			}
			L.Push(styleValue(L, s.Over(base)))
			return 1
		})
		meta.RawSetString("__metatable", lua.LString("rex.tui.style"))
		meta.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
			if L.Get(2) == lua.LString("over") {
				L.Push(over)
			} else {
				L.Push(lua.LNil)
			}
			return 1
		}))
		meta.RawSetString("__call", L.NewFunction(func(L *lua.LState) int {
			s, _ := styleOf(L.Get(1))
			sp, ok := span(L, L.Get(2))
			if !ok {
				L.RaiseError("style(text): text must be a string, a number or a span, got %s", typeName(L.Get(2)))
			}
			sp.Style = sp.Style.Over(s)
			L.Push(spanValue(L, sp))
			return 1
		}))
		meta.RawSetString("__eq", L.NewFunction(func(L *lua.LState) int {
			a, _ := styleOf(L.Get(1))
			b, _ := styleOf(L.Get(2))
			L.Push(lua.LBool(a == b))
			return 1
		}))
		meta.RawSetString("__tostring", L.NewFunction(func(L *lua.LState) int {
			L.Push(lua.LString("rex.tui.style"))
			return 1
		}))
	}
	ud := L.NewUserData()
	ud.Value = s
	L.SetMetatable(ud, meta)
	return ud
}

func styleOf(v lua.LValue) (tui.Style, bool) {
	if ud, ok := v.(*lua.LUserData); ok {
		s, ok := ud.Value.(tui.Style)
		return s, ok
	}
	return tui.Style{}, false
}

func spanValue(L *lua.LState, sp tui.Span) *lua.LUserData {
	meta := L.NewTypeMetatable("rex.tui.span")
	if meta.RawGetString("__tostring") == lua.LNil {
		meta.RawSetString("__metatable", lua.LString("rex.tui.span"))
		meta.RawSetString("__tostring", L.NewFunction(func(L *lua.LState) int {
			L.Push(lua.LString(L.CheckUserData(1).Value.(tui.Span).Text))
			return 1
		}))
	}
	ud := L.NewUserData()
	ud.Value = sp
	L.SetMetatable(ud, meta)
	return ud
}

// span is a string, a number or a span as a span.
func span(L *lua.LState, v lua.LValue) (tui.Span, bool) {
	switch v := v.(type) {
	case lua.LString, lua.LNumber:
		return tui.Span{Text: lua.LVAsString(v)}, true
	case *lua.LUserData:
		sp, ok := v.Value.(tui.Span)
		return sp, ok
	}
	return tui.Span{}, false
}

// typeName is a value's type as an error names it, a style by its own.
func typeName(v lua.LValue) string {
	if _, ok := styleOf(v); ok {
		return "style"
	}
	return v.Type().String()
}

// drawing is a call of draw, over once it has returned.
type drawing struct{ over bool }

// luaFrame is the frame Lua draws on in a drawing.
type luaFrame struct {
	tui.Frame
	pass *drawing
}

func frameValue(L *lua.LState, f tui.Frame, pass *drawing) *lua.LUserData {
	meta := L.NewTypeMetatable("rex.tui.frame")
	if meta.RawGetString("__index") == lua.LNil {
		methods := frameMethods(L)
		meta.RawSetString("__metatable", lua.LString("rex.tui.frame"))
		meta.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
			f := L.CheckUserData(1).Value.(luaFrame)
			name := lua.LVAsString(L.Get(2))
			size, isSize := map[string]int{"width": f.Width, "height": f.Height}[name]
			switch {
			case isSize && f.pass.over:
				L.RaiseError("frame.%s: %s", name, frameOver)
			case isSize:
				L.Push(lua.LNumber(size))
			default:
				L.Push(methods.RawGetString(name))
			}
			return 1
		}))
		meta.RawSetString("__tostring", L.NewFunction(func(L *lua.LState) int {
			f := L.CheckUserData(1).Value.(luaFrame)
			L.Push(lua.LString(fmt.Sprintf("rex.tui.frame (%dx%d)", f.Width, f.Height)))
			return 1
		}))
	}
	ud := L.NewUserData()
	ud.Value = luaFrame{f, pass}
	L.SetMetatable(ud, meta)
	return ud
}

const frameOver = "the draw that received this frame has returned, and a frame can be used only while its draw runs"

func frameMethods(L *lua.LState) *lua.LTable {
	methods := L.NewTable()
	for name, body := range map[string]func(L *lua.LState, f luaFrame) int{
		"print": func(L *lua.LState, f luaFrame) int {
			x, y := whole(L, "print", "x", 2), whole(L, "print", "y", 3)
			next, err := f.Print(x, y, spans(L, "print", 4)...)
			if err != nil {
				L.RaiseError("frame:print: %v", err)
			}
			L.Push(lua.LNumber(next))
			return 1
		},
		"print_right": func(L *lua.LState, f luaFrame) int {
			y := whole(L, "print_right", "y", 2)
			sp := spans(L, "print_right", 3)
			w, err := tui.SpanWidth(sp...)
			if err == nil {
				_, err = f.Print(f.Width-w+1, y, sp...)
			}
			if err != nil {
				L.RaiseError("frame:print_right: %v", err)
			}
			L.Push(lua.LNumber(f.Width - w + 1))
			return 1
		},
		"fill": func(L *lua.LState, f luaFrame) int {
			f.Fill(frameStyle(L, "fill", true))
			return 0
		},
		"apply": func(L *lua.LState, f luaFrame) int {
			f.Apply(frameStyle(L, "apply", false))
			return 0
		},
		"row": func(L *lua.LState, f luaFrame) int {
			i := whole(L, "row", "i", 2)
			row := f.Cut(0, i-1, f.Width, 1)
			if i < 1 || i > f.Height {
				row = f.Cut(0, 0, f.Width, 0)
			}
			L.Push(frameValue(L, row, f.pass))
			return 1
		},
		"cut_top":    func(L *lua.LState, f luaFrame) int { return cut(L, f, "cut_top", false, false) },
		"cut_bottom": func(L *lua.LState, f luaFrame) int { return cut(L, f, "cut_bottom", false, true) },
		"cut_left":   func(L *lua.LState, f luaFrame) int { return cut(L, f, "cut_left", true, false) },
		"cut_right":  func(L *lua.LState, f luaFrame) int { return cut(L, f, "cut_right", true, true) },
		"list":       func(L *lua.LState, _ luaFrame) int { return noWidget(L, "frame:list") },
		"field":      func(L *lua.LState, _ luaFrame) int { return noWidget(L, "frame:field") },
		"hints":      func(L *lua.LState, _ luaFrame) int { return noWidget(L, "frame:hints") },
		"text_view":  func(L *lua.LState, _ luaFrame) int { return noWidget(L, "frame:text_view") },
	} {
		methods.RawSetString(name, L.NewFunction(func(L *lua.LState) int {
			ud, _ := L.Get(1).(*lua.LUserData)
			var f luaFrame
			ok := false
			if ud != nil {
				f, ok = ud.Value.(luaFrame)
			}
			switch {
			case !ok:
				L.RaiseError("frame:%s: call it with a colon, as frame:%s(...)", name, name)
			case f.pass.over:
				L.RaiseError("frame:%s: %s", name, frameOver)
			}
			return body(L, f)
		}))
	}
	return methods
}

// cut is frame:cut_top(n) and the like: f in two, in the order they lie, n
// columns or rows taken from the start or the end.
func cut(L *lua.LState, f luaFrame, name string, across, end bool) int {
	size := f.Height
	if across {
		size = f.Width
	}
	at := min(max(whole(L, name, "n", 2), 0), size)
	if end {
		at = size - at
	}
	a, b := f.Cut(0, 0, f.Width, at), f.Cut(0, at, f.Width, size-at)
	if across {
		a, b = f.Cut(0, 0, at, f.Height), f.Cut(at, 0, size-at, f.Height)
	}
	L.Push(frameValue(L, a, f.pass))
	L.Push(frameValue(L, b, f.pass))
	return 2
}

// whole is argument n of frame:fn, a whole number; one too big for a screen
// is the biggest.
func whole(L *lua.LState, fn, name string, n int) int {
	v, ok := L.Get(n).(lua.LNumber)
	if !ok {
		L.RaiseError("frame:%s: %s must be a number, got %s", fn, name, L.Get(n).Type())
	}
	f := float64(v)
	if f != math.Trunc(f) || math.IsNaN(f) {
		L.RaiseError("frame:%s: %s must be a whole number, got %s", fn, name, numberText(f))
	}
	return int(min(max(f, -1<<30), 1<<30))
}

// numberText is a number as Lua prints it.
func numberText(f float64) string {
	if math.IsNaN(f) {
		return "nan"
	}
	return lua.LNumber(f).String()
}

func spans(L *lua.LState, fn string, from int) []tui.Span {
	var out []tui.Span
	for i := from; i <= L.GetTop(); i++ {
		sp, ok := span(L, L.Get(i))
		if !ok {
			more := ""
			if typeName(L.Get(i)) == "style" {
				more = ". To draw text in a style, call the style with the text, as style(text)"
			}
			L.RaiseError("frame:%s: argument %d must be a string, a number or a span, got %s%s", fn, i-1, typeName(L.Get(i)), more)
		}
		out = append(out, sp)
	}
	return out
}

func frameStyle(L *lua.LState, fn string, optional bool) tui.Style {
	v := L.Get(2)
	s, ok := styleOf(v)
	if !ok && !(optional && v == lua.LNil) {
		L.RaiseError("frame:%s: style must be a style from rex.tui.style, got %s", fn, v.Type())
	}
	return s
}
