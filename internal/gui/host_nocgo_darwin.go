//go:build darwin && !cgo

package gui

import (
	"fmt"
	"structs"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

// A native WebKit host for cross-builds without the Apple SDK. The normal
// macOS builder continues to use the Objective-C implementation.
type macPoint struct {
	_    structs.HostLayout
	X, Y float64
}
type macRect struct {
	_            structs.HostLayout
	Origin, Size macPoint
}

func OpenNativeWindow(title, url, _ string, dark bool) error {
	for _, framework := range []string{"Cocoa", "WebKit"} {
		path := "/System/Library/Frameworks/" + framework + ".framework/" + framework
		if _, err := purego.Dlopen(path, purego.RTLD_LAZY|purego.RTLD_GLOBAL); err != nil {
			return err
		}
	}
	sel := objc.RegisterName
	class := func(s string) objc.ID { return objc.ID(objc.GetClass(s)) }
	str := func(s string) objc.ID { return class("NSString").Send(sel("stringWithUTF8String:"), s) }
	pool := class("NSAutoreleasePool").Send(sel("new"))
	defer pool.Send(sel("drain"))
	app := class("NSApplication").Send(sel("sharedApplication"))
	app.Send(sel("setActivationPolicy:"), 0)
	delegate, err := objc.RegisterClass("OverTopWindowDelegate", objc.GetClass("NSObject"), nil, nil, []objc.MethodDef{
		{Cmd: sel("windowWillClose:"), Fn: func(_ objc.ID, _ objc.SEL, _ objc.ID) { app.Send(sel("stop:"), objc.ID(0)) }},
	})
	if err != nil {
		return err
	}
	handler := objc.ID(delegate).Send(sel("new"))
	defer handler.Send(sel("release"))
	frame := macRect{Size: macPoint{X: 1200, Y: 760}}
	window := class("NSWindow").Send(sel("alloc")).Send(sel("initWithContentRect:styleMask:backing:defer:"), frame, 15, 2, false)
	config := class("WKWebViewConfiguration").Send(sel("new"))
	defer config.Send(sel("release"))
	config.Send(sel("setWebsiteDataStore:"), class("WKWebsiteDataStore").Send(sel("nonPersistentDataStore")))
	web := class("WKWebView").Send(sel("alloc")).Send(sel("initWithFrame:configuration:"), frame, config)
	if window == 0 || web == 0 {
		return fmt.Errorf("cannot create Cocoa window or WebKit view")
	}
	defer web.Send(sel("release"))
	window.Send(sel("setDelegate:"), handler)
	window.Send(sel("setTitle:"), str(title))
	if dark {
		window.Send(sel("setAppearance:"), class("NSAppearance").Send(sel("appearanceNamed:"), str("NSAppearanceNameDarkAqua")))
	}
	window.Send(sel("setContentView:"), web)
	window.Send(sel("center"))
	// Give the first responder the standard editing shortcuts.
	bar := class("NSMenu").Send(sel("new"))
	for _, group := range []struct {
		name  string
		items [][3]string
	}{
		{"OverTop", [][3]string{{"Close OverTop", "performClose:", "q"}}},
		{"Edit", [][3]string{{"Cut", "cut:", "x"}, {"Copy", "copy:", "c"}, {"Paste", "paste:", "v"}, {"Select All", "selectAll:", "a"}}},
	} {
		heading := class("NSMenuItem").Send(sel("new"))
		menu := class("NSMenu").Send(sel("alloc")).Send(sel("initWithTitle:"), str(group.name))
		for _, item := range group.items {
			menu.Send(sel("addItemWithTitle:action:keyEquivalent:"), str(item[0]), sel(item[1]), str(item[2]))
		}
		bar.Send(sel("addItem:"), heading)
		heading.Send(sel("setSubmenu:"), menu)
		menu.Send(sel("release"))
		heading.Send(sel("release"))
	}
	app.Send(sel("setMainMenu:"), bar)
	bar.Send(sel("release"))
	address := class("NSURL").Send(sel("URLWithString:"), str(url))
	web.Send(sel("loadRequest:"), class("NSURLRequest").Send(sel("requestWithURL:"), address))
	window.Send(sel("makeKeyAndOrderFront:"), objc.ID(0))
	app.Send(sel("activateIgnoringOtherApps:"), true)
	app.Send(sel("run"))
	return nil
}
