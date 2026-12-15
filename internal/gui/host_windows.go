//go:build windows

package gui

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
)

var (
	modDwmapi                 = windows.NewLazySystemDLL("dwmapi.dll")
	procDwmSetWindowAttribute = modDwmapi.NewProc("DwmSetWindowAttribute")
)

// OpenNativeWindow launches a native Win32 desktop window backed by the OS-integrated
// Edge WebView2 engine (pure Go, CGO_ENABLED=0, zero external DLLs) keeping profile
// cache strictly inside portable dataDir.
func OpenNativeWindow(title, url, dataDir string, isDark bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	wvDataPath := filepath.Join(dataDir, "ui-cache")
	// Experiment hook for the idle-cost target: extra WebView2 browser arguments
	// (for example "--in-process-gpu"), set by the local user before launch.
	if extra := os.Getenv("OVERTOP_WEBVIEW_ARGS"); extra != "" {
		os.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", extra)
	}
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  wvDataPath,
		WindowOptions: webview2.WindowOptions{
			IconId: 1,
			Title:  title,
			Width:  1440,
			Height: 900,
			Center: true,
		},
	})
	if w == nil {
		// Rare fallback on stripped Windows Server Core without Edge WebView2
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
		select {}
	}
	defer w.Destroy()

	applyWindowsDarkTitlebar(uintptr(w.Window()), isDark)
	w.SetSize(1440, 900, webview2.HintNone)
	// A minimized Win32 WebView may still report document.hidden == false.
	// Check only the top-level window and dispatch on transitions.
	stop := make(chan struct{})
	defer close(stop)
	go func(hwnd uintptr) {
		iconic := modUser32Tray.NewProc("IsIconic")
		timer := time.NewTicker(time.Second)
		defer timer.Stop()
		minimized := false
		for {
			select {
			case <-stop:
				return
			case <-timer.C:
				v, _, _ := iconic.Call(hwnd)
				if (v != 0) == minimized {
					continue
				}
				minimized = v != 0
				code := "window.overtopMinimized=false; window.syncTelemetry?.()"
				if minimized {
					code = "window.overtopMinimized=true; window.syncTelemetry?.()"
				}
				w.Dispatch(func() { w.Eval(code) })
			}
		}
	}(uintptr(w.Window()))
	w.Navigate(url)
	w.Run()
	return nil
}

func applyWindowsDarkTitlebar(hwnd uintptr, dark bool) {
	if hwnd == 0 || procDwmSetWindowAttribute.Find() != nil {
		return
	}
	var val int32
	if dark {
		val = 1
	}
	const dwmwaUseImmersiveDarkMode = 20
	_, _, _ = procDwmSetWindowAttribute.Call(
		hwnd,
		dwmwaUseImmersiveDarkMode,
		uintptr(unsafe.Pointer(&val)),
		unsafe.Sizeof(val),
	)
}
