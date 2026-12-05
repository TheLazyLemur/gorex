//go:build darwin

package darwin

import (
	"unsafe"

	"github.com/ebitengine/purego/objc"
)

// Services: Info.plist's NSServices lists the app's services, each with
// the message (NSMessage) the system sends the app's services provider,
// which HandleService gives a method of that name.

// servicesProvider is the app's services provider, 0 until a service is
// handled.
var servicesProvider id

// HandleService performs the service whose NSMessage is message with fn,
// on the main thread, given the paths of the files sent to it. An error
// is shown to the user. Call it before the app finishes launching.
func HandleService(message string, fn func(files []string) error) {
	load()
	if servicesProvider == 0 {
		classDef("MyGoServicesProvider", "NSObject", nil, nil)
		servicesProvider = alloc("MyGoServicesProvider")
	}
	imp := objc.NewIMP(func(self id, _ objc.SEL, pboard, userData id, errOut unsafe.Pointer) {
		var files []string
		for _, u := range arrayItems(send(pboard, "readObjectsForClasses:options:", uintptr(nsArray(class("NSURL"))), 0)) {
			if sendBool(u, "isFileURL") {
				files = append(files, goString(send(u, "path")))
			}
		}
		if err := fn(files); err != nil && errOut != nil {
			*(*id)(errOut) = nsString(err.Error())
		}
	})
	objc.Class(class("MyGoServicesProvider")).AddMethod(sel(message+":userData:error:"), imp, "v@:@@^@")
}

// installServices makes the app's services provider the system's, as
// the app launches.
func installServices(app id) {
	if servicesProvider != 0 {
		send(app, "setServicesProvider:", uintptr(servicesProvider))
	}
}
