//go:build darwin

package darwin

import "testing"

// keyEq is a menu item's key and modifier mask.
type keyEq struct {
	key  string
	mods uint
}

// menuWith is a menu of one submenu holding items with key equivalents.
func menuWith(keys ...keyEq) id {
	top := send(send(class("NSMenu"), "alloc"), "initWithTitle:", uintptr(nsString("Main")))
	sub := send(send(class("NSMenu"), "alloc"), "initWithTitle:", uintptr(nsString("Pane")))
	holder := send(send(class("NSMenuItem"), "alloc"), "initWithTitle:action:keyEquivalent:", uintptr(nsString("Pane")), 0, uintptr(nsString("")))
	send(holder, "setSubmenu:", uintptr(sub))
	send(top, "addItem:", uintptr(holder))
	for _, k := range keys {
		it := send(send(class("NSMenuItem"), "alloc"), "initWithTitle:action:keyEquivalent:", uintptr(nsString(k.key)), 0, uintptr(nsString(k.key)))
		send(it, "setKeyEquivalentModifierMask:", uintptr(k.mods))
		send(sub, "addItem:", uintptr(it))
	}
	return top
}

// commandKey is a key press of key with Command.
func commandKey(key string) id {
	return msgKeyEvent(class("NSEvent"), sel("keyEventWithType:location:modifierFlags:timestamp:windowNumber:context:characters:charactersIgnoringModifiers:isARepeat:keyCode:"),
		10 /* NSEventTypeKeyDown */, NSPoint{}, 1<<20, 0, 0, 0, nsString(key), nsString(key), false, 0)
}

// TestMenuShowsOnlyShifted checks that the view takes ⌘G when the menus
// show only ⇧⌘G, which AppKit's menu would otherwise run for ⌘G (Go to
// Directory while the find bar, whose Find Next shows ⌘G, is closed).
func TestMenuShowsOnlyShifted(t *testing.T) {
	// given
	// ... a menu showing ⇧⌘G, and one showing both ⇧⌘G and ⌘G
	load()
	shiftedOnly := menuWith(keyEq{"g", 1<<20 | 1<<17})
	both := menuWith(keyEq{"g", 1<<20 | 1<<17}, keyEq{"g", 1 << 20})

	// when
	// ... ⌘G is offered to the view over each
	onShifted := menuShowsOnlyShifted(shiftedOnly, commandKey("g"))
	onBoth := menuShowsOnlyShifted(both, commandKey("g"))

	// then
	// ... the view takes it only where no item shows ⌘G
	if !onShifted || onBoth {
		t.Errorf("shifted only %v, both %v", onShifted, onBoth)
	}
}
