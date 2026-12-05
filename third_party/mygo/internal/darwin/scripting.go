//go:build darwin

package darwin

import (
	"errors"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"

	"github.com/egoist/mygo/internal/platform"
)

// AppleScript through Cocoa scripting: the app's dictionary (its sdef)
// maps each class and command to an Objective-C class by name, which
// SetScripting makes. An object of a class is an empty instance that
// carries its ID; its properties, and the application's elements, are
// answered by key-value coding misses, which ask the app.

// scripting is the app's, nil until SetScripting.
var scripting *platform.Scripting

var (
	objcSetAssociatedObject func(obj id, key unsafe.Pointer, value id, policy uintptr)
	objcGetAssociatedObject func(obj id, key unsafe.Pointer) id
	// scriptIDKey's address is the key a script object's ID is kept under.
	scriptIDKey byte
)

const (
	associationRetainNonatomic = 1
	errAEEventFailed           = -10000
)

// SetScripting makes the classes of the app's dictionary. Call it before
// the app finishes launching, when Cocoa scripting reads the dictionary.
func SetScripting(s platform.Scripting) {
	load()
	purego.RegisterLibFunc(&objcSetAssociatedObject, libObjC, "objc_setAssociatedObject")
	purego.RegisterLibFunc(&objcGetAssociatedObject, libObjC, "objc_getAssociatedObject")
	scripting = &s
	for name := range s.Classes {
		classDef(name, "NSObject", nil, []objc.MethodDef{
			method("valueForUndefinedKey:", func(self id, _ objc.SEL, key id) id {
				o := scriptObjectOf(self)
				return toObjC(scripting.Value(&o, goString(key)))
			}),
			// The specifier by which a script names the object: its ID in
			// the application's element that lists it.
			method("objectSpecifier", func(self id, _ objc.SEL) id {
				o := scriptObjectOf(self)
				app := send(class("NSScriptClassDescription"), "classDescriptionForClass:", uintptr(class("NSApplication")))
				spec := send(send(class("NSUniqueIDSpecifier"), "alloc"), "initWithContainerClassDescription:containerSpecifier:key:uniqueID:",
					uintptr(app), 0, uintptr(nsString(scripting.Classes[o.Class])), uintptr(nsString(o.ID)))
				return autorelease(spec)
			}),
			method("isEqual:", func(self id, _ objc.SEL, other id) bool {
				return other != 0 && isScriptObject(other) && scriptObjectOf(self) == scriptObjectOf(other)
			}),
			method("hash", func(self id, _ objc.SEL) uint {
				return uint(sendInt(objcGetAssociatedObject(self, unsafe.Pointer(&scriptIDKey)), "hash"))
			}),
			// A command the class responds to, as the dictionary's
			// responds-to elements name this method.
			method("mygoHandleScriptCommand:", func(self id, _ objc.SEL, cmd id) id {
				return runScriptCommand(cmd, self)
			}),
		})
	}
	for _, name := range s.Commands {
		classDef(name, "NSScriptCommand", nil, []objc.MethodDef{
			method("performDefaultImplementation", func(self id, _ objc.SEL) id { return runScriptCommand(self, 0) }),
		})
	}
}

// scriptHandlesKey reports whether the app answers a key of the
// application.
func scriptHandlesKey(key string) bool {
	if scripting == nil {
		return false
	}
	for _, k := range scripting.Keys {
		if k == key {
			return true
		}
	}
	return false
}

// newScriptObject makes an autoreleased instance of a script object's class.
func newScriptObject(o platform.ScriptObject) id {
	obj := alloc(o.Class)
	objcSetAssociatedObject(obj, unsafe.Pointer(&scriptIDKey), nsString(o.ID), associationRetainNonatomic)
	return autorelease(obj)
}

func isScriptObject(obj id) bool {
	_, ok := scripting.Classes[goString(send(send(obj, "class"), "description"))]
	return ok
}

func scriptObjectOf(obj id) platform.ScriptObject {
	return platform.ScriptObject{
		Class: goString(send(send(obj, "class"), "description")),
		ID:    goString(objcGetAssociatedObject(obj, unsafe.Pointer(&scriptIDKey))),
	}
}

// runScriptCommand gives a command to the app, with self the receiver
// whose class responds to it, 0 for a command the app performs itself.
// A command sent to several receivers is given once, with them all, at
// the first. The command waits, suspended, for an answer that comes
// later.
func runScriptCommand(cmd, self id) id {
	c := platform.ScriptCommand{
		Name:   goString(send(send(cmd, "commandDescription"), "commandName")),
		Direct: fromObjC(send(cmd, "directParameter")),
		Args:   map[string]any{},
	}
	if self != 0 {
		receivers := send(cmd, "evaluatedReceivers")
		if !sendBool(receivers, "isKindOfClass:", uintptr(class("NSArray"))) {
			receivers = nsArray(receivers)
		}
		items := arrayItems(receivers)
		if len(items) > 0 && items[0] != self {
			return 0
		}
		for _, r := range items {
			c.Receivers = append(c.Receivers, scriptObjectOf(r))
		}
	}
	args := send(cmd, "evaluatedArguments")
	for _, k := range arrayItems(send(args, "allKeys")) {
		if key := goString(k); key != "" {
			c.Args[key] = fromObjC(send(args, "objectForKey:", uintptr(k)))
		}
	}
	var (
		answered, suspended bool
		result              any
		failure             error
	)
	scripting.Command(c, func(r any, err error) {
		theBackend.runOnMain(func() {
			if answered {
				return
			}
			answered, result, failure = true, r, err
			if suspended {
				out := scriptResult(cmd, r, err)
				send(cmd, "resumeExecutionWithResult:", uintptr(out))
				release(cmd)
			}
		})
	})
	if answered {
		return scriptResult(cmd, result, failure)
	}
	suspended = true
	retain(cmd)
	send(cmd, "suspendExecution")
	return 0
}

// scriptResult is a command's result, its error set on the command.
func scriptResult(cmd id, r any, err error) id {
	if err != nil {
		code := errAEEventFailed
		var se interface{ ScriptErrorNumber() int }
		if errors.As(err, &se) {
			code = se.ScriptErrorNumber()
		}
		send(cmd, "setScriptErrorNumber:", uintptr(code))
		send(cmd, "setScriptErrorString:", uintptr(nsString(err.Error())))
		return 0
	}
	return toObjC(r)
}

// toObjC is an autoreleased Objective-C value for a Go one.
func toObjC(v any) id {
	switch v := v.(type) {
	case nil:
		return 0
	case string:
		return nsString(v)
	case bool:
		return send(class("NSNumber"), "numberWithBool:", boolArg(v))
	case int:
		return send(class("NSNumber"), "numberWithLongLong:", uintptr(v))
	case float64:
		return msgFloatID(class("NSNumber"), sel("numberWithDouble:"), v)
	case platform.ScriptObject:
		return newScriptObject(v)
	case *platform.ScriptObject:
		if v == nil {
			return 0
		}
		return newScriptObject(*v)
	case []platform.ScriptObject:
		objs := make([]id, len(v))
		for i, o := range v {
			objs[i] = newScriptObject(o)
		}
		return nsArray(objs...)
	case []any:
		objs := make([]id, len(v))
		for i, o := range v {
			objs[i] = toObjC(o)
		}
		return nsArray(objs...)
	}
	panic("mygo: no AppleScript value for a Go value of this type")
}

// fromObjC is the Go value of an Objective-C one a script sent, object
// specifiers evaluated.
func fromObjC(o id) any {
	is := func(name string) bool { return sendBool(o, "isKindOfClass:", uintptr(class(name))) }
	switch {
	case o == 0 || is("NSNull"):
		return nil
	case is("NSString"):
		return goString(o)
	case is("NSNumber"):
		if t := send(o, "objCType"); t != 0 {
			if c := **(**byte)(unsafe.Pointer(&t)); c == 'c' || c == 'B' {
				return sendBool(o, "boolValue")
			}
		}
		return msgFloat(o, sel("doubleValue"))
	case is("NSURL"):
		if sendBool(o, "isFileURL") {
			return goString(send(o, "path"))
		}
		return goString(send(o, "absoluteString"))
	case is("NSArray"):
		var out []any
		for _, it := range arrayItems(o) {
			out = append(out, fromObjC(it))
		}
		return out
	case is("NSScriptObjectSpecifier"):
		return fromObjC(send(o, "objectsByEvaluatingSpecifier"))
	case isScriptObject(o):
		return scriptObjectOf(o)
	}
	return goString(send(o, "description"))
}
