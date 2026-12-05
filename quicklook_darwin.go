package main

import (
	"fmt"
	"strings"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

// The items Quick Look's panel shows, and the object that lists them to
// it, made once.
var (
	qlItems  []string
	qlSource objc.ID
)

// systemQuickLook shows the files and web links in Quick Look's panel, as
// Rex's Quick Look does, on the main thread.
func systemQuickLook(items []string) error {
	if qlSource == 0 {
		if _, err := purego.Dlopen("/System/Library/Frameworks/Quartz.framework/Quartz", purego.RTLD_NOW|purego.RTLD_GLOBAL); err != nil {
			return err
		}
		class, err := objc.RegisterClass("GoRexQuickLookSource", objc.GetClass("NSObject"), nil, nil, []objc.MethodDef{
			{Cmd: objc.RegisterName("numberOfPreviewItemsInPreviewPanel:"), Fn: func(objc.ID, objc.SEL, objc.ID) int { return len(qlItems) }},
			{Cmd: objc.RegisterName("previewPanel:previewItemAtIndex:"), Fn: func(_ objc.ID, _ objc.SEL, _ objc.ID, i int) objc.ID { return previewURL(qlItems[i]) }},
		})
		if err != nil {
			return err
		}
		qlSource = objc.ID(class).Send(objc.RegisterName("new"))
	}
	panel := objc.ID(objc.GetClass("QLPreviewPanel")).Send(objc.RegisterName("sharedPreviewPanel"))
	if panel == 0 {
		return fmt.Errorf("no Quick Look panel")
	}
	qlItems = items
	panel.Send(objc.RegisterName("setDataSource:"), qlSource)
	panel.Send(objc.RegisterName("reloadData"))
	panel.Send(objc.RegisterName("setCurrentPreviewItemIndex:"), 0)
	panel.Send(objc.RegisterName("makeKeyAndOrderFront:"), objc.ID(0))
	return nil
}

// previewURL is an item as the panel takes it: an NSURL, a file's or the
// web's.
func previewURL(item string) objc.ID {
	s := objc.ID(objc.GetClass("NSString")).Send(objc.RegisterName("stringWithUTF8String:"), item)
	url := objc.ID(objc.GetClass("NSURL"))
	if strings.HasPrefix(item, "/") {
		return url.Send(objc.RegisterName("fileURLWithPath:"), s)
	}
	return url.Send(objc.RegisterName("URLWithString:"), s)
}
