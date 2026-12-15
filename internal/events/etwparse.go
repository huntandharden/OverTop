package events

import (
	"encoding/binary"
	"time"
	"unicode/utf16"
)

// Microsoft-Windows-Kernel-Process provider and the event ids this package decodes.
const (
	kernelProcessGUID  = "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"
	etwProcessStartID  = 1
	etwProcessStopID   = 2
	etwImageLoadID     = 5
	etwKeywordProcess  = 0x10
	filetimeToUnixSecs = 11644473600
)

func filetimeToTime(ft uint64) time.Time {
	if ft == 0 {
		return time.Time{}
	}
	return time.Unix(int64(ft/10_000_000)-filetimeToUnixSecs, int64(ft%10_000_000)*100)
}

// utf16z decodes a NUL-terminated UTF-16LE string at the start of b.
func utf16z(b []byte) string {
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// parseKernelProcess decodes ProcessStart (id 1) and ProcessStop (id 2) payloads of the
// manifest-based Kernel-Process provider:
//
//	ProcessStart: ProcessID u32, CreateTime FILETIME, ParentProcessID u32, SessionID u32, Flags u32, ImageName UTF-16z, ...
//	ProcessStop:  ProcessID u32, CreateTime FILETIME, ExitTime FILETIME, ExitCode u32, ...
//
// Layout follows the published provider manifest; it was NOT verified against a live
// Windows trace in the development environment.
func parseKernelProcess(id uint16, data []byte) (Event, bool) {
	switch id {
	case etwProcessStartID:
		if len(data) < 24 {
			return Event{}, false
		}
		return Event{
			Time:  filetimeToTime(binary.LittleEndian.Uint64(data[4:])),
			Kind:  ProcessStart,
			PID:   binary.LittleEndian.Uint32(data[0:]),
			PPID:  binary.LittleEndian.Uint32(data[12:]),
			Image: utf16z(data[24:]),
		}, true
	case etwProcessStopID:
		if len(data) < 24 {
			return Event{}, false
		}
		return Event{
			Time:     filetimeToTime(binary.LittleEndian.Uint64(data[12:])),
			Kind:     ProcessExit,
			PID:      binary.LittleEndian.Uint32(data[0:]),
			ExitCode: binary.LittleEndian.Uint32(data[20:]),
		}, true
	}
	return Event{}, false
}
