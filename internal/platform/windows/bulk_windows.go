//go:build windows

package windows

import (
	"context"
	"unsafe"

	"github.com/huntandharden/OverTop/internal/hal"
	"golang.org/x/sys/windows"
)

// Windows PIDs are often multiples of four. Mix in higher bits so that
// slow-field refreshes do not all run on the same tick.
func refreshDue(tick uint64, pid uint32) bool { return (tick+uint64(pid^(pid>>2)))%4 == 0 }

// Fetch counters in one snapshot. Fall back to Toolhelp for unsupported
// layouts or if the process list grows too rapidly. No buffer escapes listMu.
func (p *Provider) bulkProcesses(ctx context.Context, fgPID uint32, capacity int) ([]hal.ProcessSnapshot, bool) {
	const maxBuffer = 16 << 20
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return nil, false
	}
	var used uint32
	for attempt := 0; ; attempt++ {
		var addr unsafe.Pointer
		if len(p.processBuf) > 0 {
			addr = unsafe.Pointer(&p.processBuf[0])
		}
		err := windows.NtQuerySystemInformation(windows.SystemProcessInformation, addr, uint32(len(p.processBuf)), &used)
		if err == nil {
			break
		}
		if err != windows.STATUS_INFO_LENGTH_MISMATCH || attempt >= 3 || used == 0 || used > maxBuffer {
			return nil, false
		}
		p.processBuf = make([]byte, min(used+65536, maxBuffer))
	}
	if int(used) > len(p.processBuf) {
		return nil, false
	}
	buf := p.processBuf[:used]
	const size = int(unsafe.Sizeof(windows.SYSTEM_PROCESS_INFORMATION{}))
	out := make([]hal.ProcessSnapshot, 0, capacity)
	for len(buf) >= size && ctx.Err() == nil {
		info := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Pointer(&buf[0]))
		next := int(info.NextEntryOffset)
		if next != 0 && (next < size || next%8 != 0 || next > len(buf)-size) {
			return nil, false
		}
		pid := uint32(info.UniqueProcessID)
		name := "System Idle Process"
		if pid != 0 {
			n := int(info.ImageName.Length)
			base := uintptr(unsafe.Pointer(&buf[0]))
			start := uintptr(unsafe.Pointer(info.ImageName.Buffer))
			if n == 0 || n%2 != 0 || start%2 != 0 || start < base || n > len(buf) || start-base > uintptr(len(buf)-n) {
				return nil, false
			}
			name = info.ImageName.String()
		}
		ps := hal.ProcessSnapshot{
			PID: pid, PPID: uint32(info.InheritedFromUniqueProcessID), Name: name,
			Status: "running", ThreadCount: info.NumberOfThreads, Priority: hal.PriorityNormal,
			IsForeground: pid != 0 && pid == fgPID,
			IsProtected:  isProtectedWindowsProcess(pid, name),
		}
		if pid > 4 {
			st, ok := p.statics[pid]
			created := windows.Filetime{LowDateTime: uint32(info.CreateTime), HighDateTime: uint32(uint64(info.CreateTime) >> 32)}
			// Never reuse another process's identity or act on unvalidated metadata.
			if !ok || info.CreateTime <= 0 || st.create != created || refreshDue(p.tick, pid) {
				p.enrichProcess(&ps)
			} else {
				ps.StartTime, ps.ExePath, ps.AppName, ps.Username = st.start, st.exePath, st.appName, st.username
				ps.Priority, ps.AffinityMask, ps.IsEcoMode = st.prio, st.affinity, st.eco
				ps.CPUTimeKernelNs, ps.CPUTimeUserNs = uint64(info.KernelTime)*100, uint64(info.UserTime)*100
				ps.WorkingSetBytes, ps.PrivateBytes, ps.VirtualBytes = uint64(info.WorkingSetSize), uint64(info.PrivatePageCount), uint64(info.PagefileUsage)
				ps.IOReadBytes, ps.IOWriteBytes = uint64(info.ReadTransferCount), uint64(info.WriteTransferCount)
				ps.HandleCount = info.HandleCount
			}
		}
		if ps.AppName == "" {
			ps.AppName = deriveAppName(name, "")
		}
		out = append(out, ps)
		if next == 0 {
			return out, true
		}
		buf = buf[next:]
	}
	return nil, false
}
