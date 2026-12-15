//go:build darwin

package gui

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa -framework WebKit

#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>
#include <stdlib.h>

@interface OverTopAppDelegate : NSObject <NSApplicationDelegate, NSWindowDelegate>
@property (strong) NSWindow *window;
@property (strong) WKWebView *webview;
@property (copy) NSString *initialURL;
@property (copy) NSString *winTitle;
@property (assign) BOOL darkTheme;
@end

@implementation OverTopAppDelegate
- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    NSRect frame = NSMakeRect(0, 0, 1440, 900);
    NSUInteger style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                       NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable;
    self.window = [[NSWindow alloc] initWithContentRect:frame
                                              styleMask:style
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    [self.window setTitle:self.winTitle];
    [self.window center];
    [self.window setDelegate:self];
    if (self.darkTheme) {
        if (@available(macOS 10.14, *)) {
            self.window.appearance = [NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
        }
    }

    WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
    self.webview = [[WKWebView alloc] initWithFrame:[[self.window contentView] bounds] configuration:cfg];
    [self.webview setAutoresizingMask:(NSViewWidthSizable | NSViewHeightSizable)];
    [[self.window contentView] addSubview:self.webview];

    NSURL *nsurl = [NSURL URLWithString:self.initialURL];
    NSURLRequest *req = [NSURLRequest requestWithURL:nsurl];
    [self.webview loadRequest:req];

    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    return YES;
}
@end

static void runOverTopMacWindow(const char *title, const char *url, int isDark) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];

        OverTopAppDelegate *del = [[OverTopAppDelegate alloc] init];
        del.winTitle = [NSString stringWithUTF8String:title];
        del.initialURL = [NSString stringWithUTF8String:url];
        del.darkTheme = (isDark != 0);

        [NSApp setDelegate:del];
        [NSApp run];
    }
}
*/
import "C"
import (
	"runtime"
	"unsafe"
)

// OpenNativeWindow launches a native Cocoa NSWindow + WKWebView on macOS using built-in system frameworks.
func OpenNativeWindow(title, url, _ string, isDark bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cTitle := C.CString(title)
	cURL := C.CString(url)
	defer C.free(unsafe.Pointer(cTitle))
	defer C.free(unsafe.Pointer(cURL))

	darkFlag := C.int(0)
	if isDark {
		darkFlag = 1
	}
	C.runOverTopMacWindow(cTitle, cURL, darkFlag)
	return nil
}
