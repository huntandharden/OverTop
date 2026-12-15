//go:build windows

package main

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetThreadTimes = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetThreadTimes")

func threadSnapshot(pid uint32) map[uint32]threadCPU {
	out := map[uint32]threadCPU{}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(snap)
	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	var oldest uint64
	var oldestID uint32
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != pid {
			continue
		}
		h, e := windows.OpenThread(windows.THREAD_QUERY_LIMITED_INFORMATION, false, te.ThreadID)
		if e != nil {
			continue
		}
		var c, x, k, u windows.Filetime
		if r, _, _ := procGetThreadTimes.Call(uintptr(h), uintptr(unsafe.Pointer(&c)), uintptr(unsafe.Pointer(&x)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&u))); r != 0 {
			kern := uint64(k.HighDateTime)<<32 | uint64(k.LowDateTime)
			user := uint64(u.HighDateTime)<<32 | uint64(u.LowDateTime)
			cpu := time.Duration(kern+user) * 100
			created := uint64(c.HighDateTime)<<32 | uint64(c.LowDateTime)
			if oldest == 0 || created < oldest {
				oldest, oldestID = created, te.ThreadID
			}
			out[te.ThreadID] = threadCPU{cpu, ""}
		}
		windows.CloseHandle(h)
	}
	if t, ok := out[oldestID]; ok {
		t.label = "first thread (window / message loop)"
		out[oldestID] = t
	}
	return out
}
