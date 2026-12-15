//go:build windows

package windows

import (
	"context"
	"fmt"
	"strings"
	"unsafe"

	"github.com/huntandharden/OverTop/internal/hal"
	"golang.org/x/sys/windows"
)

type waitChainObjectType uint32

const (
	wctCriticalSectionType waitChainObjectType = 1
	wctSendMessageType     waitChainObjectType = 2
	wctMutexType           waitChainObjectType = 3
	wctAlpcType            waitChainObjectType = 4
	wctComType             waitChainObjectType = 5
	wctThreadWaitType      waitChainObjectType = 6
	wctProcessWaitType     waitChainObjectType = 7
	wctThreadType          waitChainObjectType = 8
	wctComActivationType   waitChainObjectType = 9
	wctUnknownType         waitChainObjectType = 10
	wctSocketIoType        waitChainObjectType = 11
	wctSmbIoType           waitChainObjectType = 12
)

type waitChainObjectStatus uint32

const (
	wctStatusRunning waitChainObjectStatus = 2
	wctStatusBlocked waitChainObjectStatus = 3
)

const wctMaxNodeCount = 16

const (
	memFree   = 0x00010000
	memMapped = 0x00040000
	memImage  = 0x01000000
)

// WAITCHAIN_NODE_INFO layout matching Win32 Wait Chain Traversal API (wct.h).
type waitChainNodeInfo struct {
	ObjectType   waitChainObjectType
	ObjectStatus waitChainObjectStatus
	UnionData    [280]byte // ObjectName[128] WCHAR + TimeOut + Alertable OR ThreadObject (ProcessId, ThreadId, WaitTime, ContextSwitches)
}

type systemHandleTableEntryInfoEx struct {
	Object                uintptr
	UniqueProcessId       uintptr
	HandleValue           uintptr
	GrantedAccess         uint32
	CreatorBackTraceIndex uint16
	ObjectTypeIndex       uint16
	HandleAttributes      uint32
	Reserved              uint32
}

// InspectProcess collects threads, wait chains, loaded DLL modules, virtual memory regions,
// open handles, and security token privileges for a target Windows PID.
func (p *Provider) InspectProcess(ctx context.Context, pid uint32) (*hal.ProcessInspection, error) {
	res := &hal.ProcessInspection{
		PID: pid,
	}

	hQuery, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		hQuery, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			res.InspectNote = fmt.Sprintf("Process open restricted (%v). Run elevated for system processes.", err)
		} else {
			res.InspectNote = "Limited access (VM read restricted; memory maps may be partial)."
		}
	}
	if hQuery != 0 {
		defer windows.CloseHandle(hQuery)
		var pathBuf [windows.MAX_PATH * 2]uint16
		pathLen := uint32(len(pathBuf))
		if windows.QueryFullProcessImageName(hQuery, 0, &pathBuf[0], &pathLen) == nil && pathLen > 0 {
			res.ExePath = windows.UTF16ToString(pathBuf[:pathLen])
			parts := strings.Split(strings.ReplaceAll(res.ExePath, "/", `\`), `\`)
			res.Name = parts[len(parts)-1]
		}
		res.Privileges = inspectTokenPrivileges(hQuery)
		res.MemoryRegions = inspectMemoryRegions(ctx, hQuery, 256)
	}

	res.Threads, res.WaitChains = inspectThreadsAndWaitChains(ctx, pid)
	res.Modules = inspectModules(pid)
	res.Handles = inspectProcessHandles(pid, 300)
	return res, nil
}

func inspectThreadsAndWaitChains(ctx context.Context, pid uint32) ([]hal.ThreadDetail, []hal.WaitChainNode) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return nil, nil
	}
	defer windows.CloseHandle(snap)

	wctSession, _, _ := procOpenThreadWaitChainSession.Call(0, 0)
	if wctSession != 0 {
		defer procCloseThreadWaitChainSession.Call(wctSession)
	}

	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	if err := windows.Thread32First(snap, &te); err != nil {
		return nil, nil
	}

	var threads []hal.ThreadDetail
	var chains []hal.WaitChainNode

	for {
		select {
		case <-ctx.Done():
			return threads, chains
		default:
		}

		if te.OwnerProcessID == pid {
			td := hal.ThreadDetail{
				TID:      te.ThreadID,
				Priority: te.BasePri,
				State:    "ready/running",
			}

			if th, err := windows.OpenThread(windows.THREAD_QUERY_LIMITED_INFORMATION, false, te.ThreadID); err == nil {
				var cFT, eFT, kFT, uFT windows.Filetime
				if r, _, _ := procGetThreadTimes.Call(
					uintptr(th),
					uintptr(unsafe.Pointer(&cFT)),
					uintptr(unsafe.Pointer(&eFT)),
					uintptr(unsafe.Pointer(&kFT)),
					uintptr(unsafe.Pointer(&uFT)),
				); r != 0 {
					td.CPUTimeMs = (filetimeToDurationNs(kFT) + filetimeToDurationNs(uFT)) / 1_000_000
				}
				if procGetThreadDescription.Find() == nil {
					var descPtr *uint16
					hr, _, _ := procGetThreadDescription.Call(uintptr(th), uintptr(unsafe.Pointer(&descPtr)))
					if hr == 0 && descPtr != nil {
						td.Name = windows.UTF16PtrToString(descPtr)
						_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(descPtr)))
					}
				}
				if r, _, _ := procGetThreadPriority.Call(uintptr(th)); int32(r) != 0x7fffffff {
					td.Priority = int32(r)
				}
				windows.CloseHandle(th)
			}

			if wctSession != 0 {
				if wc, blocked := queryThreadWaitChain(wctSession, te.ThreadID); blocked {
					td.State = "blocked"
					td.WaitReason = wc.Summary
					chains = append(chains, wc)
				}
			}

			threads = append(threads, td)
		}

		te.Size = uint32(unsafe.Sizeof(te))
		if err := windows.Thread32Next(snap, &te); err != nil {
			break
		}
	}
	return threads, chains
}

func queryThreadWaitChain(session uintptr, tid uint32) (hal.WaitChainNode, bool) {
	var nodes [wctMaxNodeCount]waitChainNodeInfo
	nodeCount := uint32(wctMaxNodeCount)
	var isCycle uint32

	r1, _, _ := procGetThreadWaitChain.Call(
		session,
		0,
		0x7, // WCT_GETINFO_ALL_FLAGS
		uintptr(tid),
		uintptr(unsafe.Pointer(&nodeCount)),
		uintptr(unsafe.Pointer(&nodes[0])),
		uintptr(unsafe.Pointer(&isCycle)),
	)
	if r1 == 0 || nodeCount == 0 {
		return hal.WaitChainNode{}, false
	}
	if nodes[0].ObjectStatus == wctStatusRunning && nodeCount == 1 {
		return hal.WaitChainNode{}, false
	}

	wc := hal.WaitChainNode{
		TID:          tid,
		IsDeadlocked: isCycle != 0,
	}

	var parts []string
	for i := uint32(0); i < nodeCount && i < wctMaxNodeCount; i++ {
		n := &nodes[i]
		kind := formatWCTType(n.ObjectType)
		if n.ObjectType == wctThreadType {
			tPid := *(*uint32)(unsafe.Pointer(&n.UnionData[0]))
			tTid := *(*uint32)(unsafe.Pointer(&n.UnionData[4]))
			parts = append(parts, fmt.Sprintf("Thread(PID=%d,TID=%d)", tPid, tTid))
			if i > 0 && wc.BlockedOnPID == 0 {
				wc.BlockedOnPID = tPid
				wc.BlockedOnTID = tTid
			}
		} else {
			if wc.ResourceKind == "" {
				wc.ResourceKind = kind
			}
			parts = append(parts, kind)
		}
	}
	wc.Summary = strings.Join(parts, " -> ")
	if wc.IsDeadlocked {
		wc.Summary = "[DEADLOCK] " + wc.Summary
	}
	return wc, len(parts) > 1 || nodes[0].ObjectStatus == wctStatusBlocked
}

func formatWCTType(t waitChainObjectType) string {
	switch t {
	case wctCriticalSectionType:
		return "CriticalSection"
	case wctSendMessageType:
		return "SendMessage(Window)"
	case wctMutexType:
		return "Mutex"
	case wctAlpcType:
		return "ALPC/RPC"
	case wctComType, wctComActivationType:
		return "COM"
	case wctThreadWaitType:
		return "ThreadWait"
	case wctProcessWaitType:
		return "ProcessWait"
	case wctSocketIoType:
		return "SocketIO"
	case wctSmbIoType:
		return "SmbIO"
	default:
		return "SyncObject"
	}
}

func inspectModules(pid uint32) []hal.ModuleDetail {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	var me windows.ModuleEntry32
	me.Size = uint32(unsafe.Sizeof(me))
	if err := windows.Module32First(snap, &me); err != nil {
		return nil
	}

	var mods []hal.ModuleDetail
	for {
		mods = append(mods, hal.ModuleDetail{
			Name:        windows.UTF16ToString(me.Module[:]),
			Path:        windows.UTF16ToString(me.ExePath[:]),
			BaseAddress: fmt.Sprintf("0x%x", me.ModBaseAddr),
			SizeBytes:   uint64(me.ModBaseSize),
		})
		me.Size = uint32(unsafe.Sizeof(me))
		if err := windows.Module32Next(snap, &me); err != nil {
			break
		}
	}
	return mods
}

func inspectMemoryRegions(ctx context.Context, proc windows.Handle, limit int) []hal.MemoryRegion {
	var regions []hal.MemoryRegion
	var addr uintptr
	const maxUserAddr = uintptr(0x7FFFFFFEFFFF)
	var mbi windows.MemoryBasicInformation

	for addr < maxUserAddr && len(regions) < limit {
		select {
		case <-ctx.Done():
			return regions
		default:
		}

		err := windows.VirtualQueryEx(proc, addr, &mbi, unsafe.Sizeof(mbi))
		if err != nil || mbi.RegionSize == 0 {
			break
		}
		if mbi.State != memFree {
			var mapped string
			if mbi.Type == memMapped || mbi.Type == memImage {
				var nameBuf [windows.MAX_PATH * 2]uint16
				if r, _, _ := procK32GetMappedFileNameW.Call(
					uintptr(proc),
					mbi.BaseAddress,
					uintptr(unsafe.Pointer(&nameBuf[0])),
					uintptr(len(nameBuf)),
				); r > 0 {
					mapped = windows.UTF16ToString(nameBuf[:r])
				}
			}
			regions = append(regions, hal.MemoryRegion{
				BaseAddress: fmt.Sprintf("0x%x", mbi.BaseAddress),
				SizeBytes:   uint64(mbi.RegionSize),
				Protection:  formatMemProtect(mbi.Protect),
				State:       formatMemState(mbi.State, mbi.Type),
				MappedFile:  mapped,
			})
		}

		next := mbi.BaseAddress + mbi.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}
	return regions
}

func formatMemProtect(prot uint32) string {
	switch prot & 0xFF {
	case windows.PAGE_READONLY:
		return "r--"
	case windows.PAGE_READWRITE, windows.PAGE_WRITECOPY:
		return "rw-"
	case windows.PAGE_EXECUTE:
		return "--x"
	case windows.PAGE_EXECUTE_READ:
		return "r-x"
	case windows.PAGE_EXECUTE_READWRITE, windows.PAGE_EXECUTE_WRITECOPY:
		return "rwx"
	case windows.PAGE_NOACCESS:
		return "---"
	default:
		return fmt.Sprintf("0x%x", prot)
	}
}

func formatMemState(state, memType uint32) string {
	s := "Reserve"
	if state == windows.MEM_COMMIT {
		s = "Commit"
	}
	switch memType {
	case memImage:
		return s + "/Image"
	case memMapped:
		return s + "/Mapped"
	default:
		return s + "/Private"
	}
}

type luid struct {
	LowPart  uint32
	HighPart int32
}

type luidAndAttributes struct {
	Luid       luid
	Attributes uint32
}

func inspectTokenPrivileges(proc windows.Handle) []hal.SecurityClaim {
	var tok windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &tok); err != nil {
		return nil
	}
	defer tok.Close()

	var needed uint32
	_ = windows.GetTokenInformation(tok, windows.TokenPrivileges, nil, 0, &needed)
	if needed == 0 {
		return nil
	}
	buf := make([]byte, needed)
	if err := windows.GetTokenInformation(tok, windows.TokenPrivileges, &buf[0], needed, &needed); err != nil {
		return nil
	}

	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	offset := unsafe.Sizeof(uint32(0))
	entrySize := unsafe.Sizeof(luidAndAttributes{})
	var claims []hal.SecurityClaim

	for i := uint32(0); i < count; i++ {
		pos := offset + uintptr(i)*entrySize
		if pos+entrySize > uintptr(len(buf)) {
			break
		}
		entry := (*luidAndAttributes)(unsafe.Pointer(&buf[pos]))
		var nameBuf [128]uint16
		nameLen := uint32(len(nameBuf))
		r1, _, _ := procLookupPrivilegeNameW.Call(
			0,
			uintptr(unsafe.Pointer(&entry.Luid)),
			uintptr(unsafe.Pointer(&nameBuf[0])),
			uintptr(unsafe.Pointer(&nameLen)),
		)
		if r1 != 0 && nameLen > 0 {
			claims = append(claims, hal.SecurityClaim{
				Name:    windows.UTF16ToString(nameBuf[:nameLen]),
				Enabled: (entry.Attributes & windows.SE_PRIVILEGE_ENABLED) != 0,
				Kind:    "TokenPrivilege",
			})
		}
	}
	return claims
}

func inspectProcessHandles(pid uint32, maxItems int) []hal.HandleDetail {
	bufSize := uint32(4 * 1024 * 1024)
	var buf []byte
	const statusInfoLengthMismatch = 0xC0000004

	for attempt := 0; attempt < 8; attempt++ {
		buf = make([]byte, bufSize)
		var retLen uint32
		r1, _, _ := procNtQuerySystemInformation.Call(
			systemExtendedHandleInformation,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(bufSize),
			uintptr(unsafe.Pointer(&retLen)),
		)
		if r1 == 0 {
			break
		}
		if uint32(r1) == statusInfoLengthMismatch {
			if retLen > bufSize {
				bufSize = retLen + 1024*1024
			} else {
				bufSize *= 2
			}
			if bufSize > 64*1024*1024 {
				return nil
			}
			continue
		}
		return nil
	}

	if uintptr(len(buf)) < 2*unsafe.Sizeof(uintptr(0)) {
		return nil
	}
	numHandles := *(*uintptr)(unsafe.Pointer(&buf[0]))
	offset := 2 * unsafe.Sizeof(uintptr(0))
	entrySize := unsafe.Sizeof(systemHandleTableEntryInfoEx{})

	out := make([]hal.HandleDetail, 0, 64)
	targetPID := uintptr(pid)
	for i := uintptr(0); i < numHandles && len(out) < maxItems; i++ {
		pos := offset + i*entrySize
		if pos+entrySize > uintptr(len(buf)) {
			break
		}
		entry := (*systemHandleTableEntryInfoEx)(unsafe.Pointer(&buf[pos]))
		if entry.UniqueProcessId != targetPID {
			continue
		}
		out = append(out, hal.HandleDetail{
			HandleOrFD: fmt.Sprintf("0x%x", entry.HandleValue),
			Kind:       fmt.Sprintf("Type#%d", entry.ObjectTypeIndex),
			Target:     fmt.Sprintf("KernelObj@0x%x", entry.Object),
			Access:     fmt.Sprintf("0x%08x", entry.GrantedAccess),
		})
	}
	return out
}
