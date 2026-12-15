//go:build windows

package events

// Optional symbol resolution through dbghelp (OVERTOP_SYMBOLS=1, requires OVERTOP_ETW_STACKS=1).
// Resolves exported names and any PDB dbghelp finds via _NT_SYMBOL_PATH. OverTop never sets a
// symbol server itself: a Microsoft symbol server lookup would send module identifiers
// (name, GUID, age) off the machine, so the operator must opt in by setting _NT_SYMBOL_PATH.
// UNVERIFIED on a real Windows host.

import (
	"encoding/binary"
	"fmt"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	dbghelpDLL       = windows.NewLazySystemDLL("dbghelp.dll")
	procSymInit      = dbghelpDLL.NewProc("SymInitializeW")
	procSymLoadMod   = dbghelpDLL.NewProc("SymLoadModuleExW")
	procSymFromAddr  = dbghelpDLL.NewProc("SymFromAddrW")
	procSymSetOpts   = dbghelpDLL.NewProc("SymSetOptions")
	symOptDeferred   = 0x4     // SYMOPT_DEFERRED_LOADS
	symOptUndecorate = 0x2     // SYMOPT_UNDNAME
	symOptNoPrompts  = 0x80000 // SYMOPT_NO_PROMPTS
)

const symInfoSize = 88 // sizeof(SYMBOL_INFOW)

// newSymbolizer returns a resolver: pid+address -> "module!function+0xoff" or "" when unknown.
// Each PID is registered with dbghelp under a fake process handle (its PID), with its modules
// loaded from the image-load events the collector saw.
func newSymbolizer(mods *ModuleMap) func(pid uint32, addr uint64) string {
	var mu sync.Mutex
	inited := map[uint32]bool{}
	loaded := map[[2]uint64]bool{}
	procSymSetOpts.Call(uintptr(symOptDeferred | symOptUndecorate | symOptNoPrompts))
	return func(pid uint32, addr uint64) string {
		path, base, size, ok := mods.Lookup(pid, addr)
		if !ok {
			return ""
		}
		mu.Lock()
		defer mu.Unlock()
		h := uintptr(pid) + 0x10000000 // a handle value unique to dbghelp, not a real process handle
		if !inited[pid] {
			sp := os.Getenv("_NT_SYMBOL_PATH")
			var spp *uint16
			if sp != "" {
				spp, _ = windows.UTF16PtrFromString(sp)
			}
			if r, _, _ := procSymInit.Call(h, uintptr(unsafe.Pointer(spp)), 0); r == 0 {
				return ""
			}
			inited[pid] = true
		}
		if key := [2]uint64{uint64(pid), base}; !loaded[key] {
			loaded[key] = true
			p, _ := windows.UTF16PtrFromString(devicePathToDOS(path))
			procSymLoadMod.Call(h, 0, uintptr(unsafe.Pointer(p)), 0, uintptr(base), uintptr(size), 0, 0)
		}
		buf := make([]byte, symInfoSize+512*2)
		binary.LittleEndian.PutUint32(buf[0:], symInfoSize)
		binary.LittleEndian.PutUint32(buf[80:], 512) // MaxNameLen (characters)
		var disp uint64
		if r, _, _ := procSymFromAddr.Call(h, uintptr(addr), uintptr(unsafe.Pointer(&disp)), uintptr(unsafe.Pointer(&buf[0]))); r == 0 {
			return ""
		}
		n := int(binary.LittleEndian.Uint32(buf[76:])) // NameLen
		if n <= 0 || n > 512 {
			return ""
		}
		name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[84])), n))
		return fmt.Sprintf("%s!%s+0x%x", moduleBase(path), name, disp)
	}
}

func moduleBase(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '\\' || p[i] == '/' {
			return p[i+1:]
		}
	}
	return p
}

// devicePathToDOS converts \Device\HarddiskVolumeN\... (as ETW reports) to a drive path;
// unknown devices are returned unchanged.
func devicePathToDOS(p string) string {
	for d := 'A'; d <= 'Z'; d++ {
		drive := string(d) + ":"
		buf := make([]uint16, 512)
		dp, _ := windows.UTF16PtrFromString(drive)
		n, err := windows.QueryDosDevice(dp, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			continue
		}
		dev := windows.UTF16ToString(buf)
		if len(p) > len(dev) && p[:len(dev)] == dev && p[len(dev)] == '\\' {
			return drive + p[len(dev):]
		}
	}
	return p
}
