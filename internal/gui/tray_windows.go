//go:build windows

package gui

import (
	"context"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modShell32           = windows.NewLazySystemDLL("shell32.dll")
	modUser32Tray        = windows.NewLazySystemDLL("user32.dll")
	procShellNotifyIconW = modShell32.NewProc("Shell_NotifyIconW")
	procLoadIconW        = modUser32Tray.NewProc("LoadIconW")
	procCreateWindowExW  = modUser32Tray.NewProc("CreateWindowExW")
	procDestroyWindow    = modUser32Tray.NewProc("DestroyWindow")
)

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     uintptr
}

func StartSystemTray(ctx context.Context, tooltipFn func() string) func() {
	clsName, _ := syscall.UTF16PtrFromString("STATIC")
	winName, _ := syscall.UTF16PtrFromString("OverTopTrayHost")
	const hwndMessage = ^uintptr(2)

	hwnd, _, _ := procCreateWindowExW.Call(
		0, uintptr(unsafe.Pointer(clsName)), uintptr(unsafe.Pointer(winName)),
		0, 0, 0, 0, 0, hwndMessage, 0, 0, 0,
	)
	if hwnd == 0 {
		return func() {}
	}
	var module windows.Handle
	var hIcon uintptr
	if windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, nil, &module) == nil {
		hIcon, _, _ = procLoadIconW.Call(uintptr(module), 1)
	}
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, 32512)
	}
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = hwnd
	nid.UID = 1
	nid.UFlags = 0x00000002 | 0x00000004 // NIF_ICON | NIF_TIP
	nid.HIcon = hIcon
	setTrayTip(&nid.SzTip, "OverTop Portable")

	if r, _, _ := procShellNotifyIconW.Call(0, uintptr(unsafe.Pointer(&nid))); r == 0 {
		procDestroyWindow.Call(hwnd)
		return func() {}
	}

	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if tooltipFn != nil {
					setTrayTip(&nid.SzTip, tooltipFn())
					procShellNotifyIconW.Call(1, uintptr(unsafe.Pointer(&nid)))
				}
			}
		}
	}()

	return func() {
		procShellNotifyIconW.Call(2, uintptr(unsafe.Pointer(&nid)))
		procDestroyWindow.Call(hwnd)
	}
}

func setTrayTip(dst *[128]uint16, text string) {
	for i := range dst {
		dst[i] = 0
	}
	u16, err := syscall.UTF16FromString(text)
	if err != nil {
		return
	}
	limit := len(dst) - 1
	if len(u16) < limit {
		limit = len(u16)
	}
	copy(dst[:limit], u16[:limit])
}
