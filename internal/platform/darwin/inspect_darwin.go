//go:build darwin

package darwin

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"sort"
	"unsafe"

	"github.com/huntandharden/OverTop/internal/hal"
	"golang.org/x/sys/unix"
)

type procFDInfo struct {
	FD     int32
	FDType uint32
}

// proc_threadinfo layout (120 bytes on 64-bit Darwin)
type procThreadInfo struct {
	UserTime    uint64
	SystemTime  uint64
	CpuUsage    int32
	Policy      int32
	RunState    int32
	Flags       int32
	SuspendCnt  int32
	CurPri      int32
	Priority    int32
	MaxPriority int32
	Name        [64]byte
}

func (p *Provider) InspectProcess(ctx context.Context, pid uint32) (*hal.ProcessInspection, error) {
	res := &hal.ProcessInspection{
		PID: pid,
	}
	if !initLibSystem() {
		res.InspectNote = "libSystem.B.dylib unavailable"
		return res, nil
	}

	var pathBuf [4096]byte
	if n := sysLib.procPidpath(int32(pid), uintptr(unsafe.Pointer(&pathBuf[0])), uint32(len(pathBuf))); n > 0 {
		res.ExePath = string(pathBuf[:n])
	}

	res.Threads, res.WaitChains = p.inspectDarwinThreads(int32(pid))
	res.Handles, _ = inspectDarwinFDs(int32(pid), "", 300)
	res.Modules, res.MemoryRegions = inspectDarwinMappedRegions(int32(pid))
	res.Privileges = inspectDarwinSecurityClaims(int32(pid))

	if len(res.Threads) == 0 && os.Geteuid() != 0 {
		res.InspectNote = "Process owned by another user or protected by macOS SIP. Run elevated (sudo) for cross-user Mach inspection."
	}
	return res, nil
}

func (p *Provider) inspectDarwinThreads(pid int32) ([]hal.ThreadDetail, []hal.WaitChainNode) {
	var tids [256]uint64
	nBytes := sysLib.procPidinfo(pid, procPidListThreads, 0, uintptr(unsafe.Pointer(&tids[0])), int32(len(tids)*8))
	if nBytes <= 0 {
		return nil, nil
	}
	count := int(nBytes) / 8
	if count > len(tids) {
		count = len(tids)
	}

	var threads []hal.ThreadDetail
	var chains []hal.WaitChainNode

	for i := 0; i < count; i++ {
		var ti procThreadInfo
		got := sysLib.procPidinfo(pid, procPidThreadInfo, tids[i], uintptr(unsafe.Pointer(&ti)), int32(unsafe.Sizeof(ti)))
		if got <= 0 {
			continue
		}
		state := formatDarwinThreadState(ti.RunState)
		tName := cString(ti.Name[:])
		cpuMs := (p.machTicksToNs(ti.UserTime) + p.machTicksToNs(ti.SystemTime)) / 1_000_000
		shortTID := uint32(tids[i] & 0xFFFFFFFF)

		td := hal.ThreadDetail{
			TID:       shortTID,
			Name:      tName,
			State:     state,
			Priority:  ti.CurPri,
			CPUTimeMs: cpuMs,
		}
		if ti.RunState == 2 || ti.RunState == 4 { // stopped or uninterruptible wait
			reason := fmt.Sprintf("Kernel wait (%s)", state)
			td.WaitReason = reason
			chains = append(chains, hal.WaitChainNode{
				TID:          shortTID,
				Summary:      fmt.Sprintf("Thread %d (%s) -> %s", shortTID, tName, reason),
				ResourceKind: state,
			})
		}
		threads = append(threads, td)
	}
	return threads, chains
}

func formatDarwinThreadState(st int32) string {
	switch st {
	case 1:
		return "running"
	case 2:
		return "stopped"
	case 3:
		return "waiting"
	case 4:
		return "uninterruptible"
	case 5:
		return "halted"
	default:
		return "unknown"
	}
}

func inspectDarwinFDs(pid int32, procName string, maxItems int) ([]hal.HandleDetail, []hal.PortBinding) {
	bufBytes := sysLib.procPidinfo(pid, procPidListFDs, 0, 0, 0)
	if bufBytes <= 0 {
		return nil, nil
	}
	count := int(bufBytes) / int(unsafe.Sizeof(procFDInfo{}))
	if count <= 0 {
		return nil, nil
	}
	fds := make([]procFDInfo, count+16)
	got := sysLib.procPidinfo(pid, procPidListFDs, 0, uintptr(unsafe.Pointer(&fds[0])), int32(len(fds)*int(unsafe.Sizeof(procFDInfo{}))))
	if got <= 0 {
		return nil, nil
	}
	actual := int(got) / int(unsafe.Sizeof(procFDInfo{}))

	var handles []hal.HandleDetail
	var ports []hal.PortBinding

	for i := 0; i < actual; i++ {
		fd := fds[i]
		switch fd.FDType {
		case proxFDTypeVnode:
			if len(handles) < maxItems {
				// vnode_fdinfowithpath is 1200 bytes; vip_path starts at offset 176 (MAXPATHLEN=1024).
				var vbuf [1216]byte
				if n := sysLib.procPidfdinfo(pid, fd.FD, procPidFDVnodePathInfo, uintptr(unsafe.Pointer(&vbuf[0])), int32(len(vbuf))); n >= 180 {
					path := cString(vbuf[176:])
					handles = append(handles, hal.HandleDetail{
						HandleOrFD: fmt.Sprintf("fd:%d", fd.FD),
						Kind:       "Vnode/File",
						Target:     path,
					})
				}
			}
		case proxFDTypeSocket:
			if pb, desc, ok := decodeSocketFD(pid, fd.FD, procName); ok {
				if len(handles) < maxItems {
					handles = append(handles, hal.HandleDetail{
						HandleOrFD: fmt.Sprintf("fd:%d", fd.FD),
						Kind:       "Socket",
						Target:     desc,
					})
				}
				if pb.LocalPort > 0 {
					ports = append(ports, pb)
				}
			}
		case proxFDTypePipe:
			if len(handles) < maxItems {
				handles = append(handles, hal.HandleDetail{
					HandleOrFD: fmt.Sprintf("fd:%d", fd.FD),
					Kind:       "Pipe",
					Target:     "Anonymous Pipe",
				})
			}
		case proxFDTypeKqueue:
			if len(handles) < maxItems {
				handles = append(handles, hal.HandleDetail{
					HandleOrFD: fmt.Sprintf("fd:%d", fd.FD),
					Kind:       "Kqueue",
					Target:     "Event Queue",
				})
			}
		}
	}
	return handles, ports
}

// decodeSocketFD parses XNU socket_fdinfo (792 bytes) for AF_INET / AF_INET6 TCP & UDP sockets
// directly via proc_pidfdinfo without spawning lsof.
func decodeSocketFD(pid int32, fd int32, procName string) (hal.PortBinding, string, bool) {
	var sbuf [832]byte
	got := sysLib.procPidfdinfo(pid, fd, procPidFDSocketInfo, uintptr(unsafe.Pointer(&sbuf[0])), int32(len(sbuf)))
	if got < 700 {
		return hal.PortBinding{}, "", false
	}
	// proc_fileinfo is 24 bytes; socket_info starts at offset 24.
	// Inside socket_info: soi_family is at +136 (buf[160]), soi_kind is at +148 (buf[172]), soi_proto (pri_in / pri_tcp) starts at +160 (buf[184]).
	soiFamily := int32(binary.LittleEndian.Uint32(sbuf[160:164]))
	soiKind := int32(binary.LittleEndian.Uint32(sbuf[172:176]))
	if soiFamily != unix.AF_INET && soiFamily != unix.AF_INET6 {
		return hal.PortBinding{}, fmt.Sprintf("AF_%d", soiFamily), true
	}
	// SOCKINFO_IN = 1 (UDP/IP), SOCKINFO_TCP = 2 (TCP)
	if soiKind != 1 && soiKind != 2 {
		return hal.PortBinding{}, "IPSocket", true
	}

	inBase := 184
	fport := binary.BigEndian.Uint16(sbuf[inBase+16 : inBase+18])
	lport := binary.BigEndian.Uint16(sbuf[inBase+18 : inBase+20])
	vflag := sbuf[inBase+36] // INI_IPV4=1, INI_IPV6=2

	var localIP, remoteIP, proto string
	if vflag == 2 || soiFamily == unix.AF_INET6 {
		remoteIP = net.IP(sbuf[inBase+48 : inBase+64]).String()
		localIP = net.IP(sbuf[inBase+64 : inBase+80]).String()
		if soiKind == 2 {
			proto = "tcp6"
		} else {
			proto = "udp6"
		}
	} else {
		remoteIP = net.IP(sbuf[inBase+60 : inBase+64]).String()
		localIP = net.IP(sbuf[inBase+76 : inBase+80]).String()
		if soiKind == 2 {
			proto = "tcp"
		} else {
			proto = "udp"
		}
	}

	state := "LISTEN"
	if soiKind == 2 {
		// In tcp_sockinfo, tcpsi_state immediately follows in_sockinfo (88 bytes -> offset 184+88 = 272).
		tcpState := int32(binary.LittleEndian.Uint32(sbuf[272:276]))
		state = formatDarwinTCPState(tcpState)
	}

	pb := hal.PortBinding{
		Protocol:   proto,
		LocalIP:    localIP,
		LocalPort:  lport,
		RemoteIP:   remoteIP,
		RemotePort: fport,
		State:      state,
		PID:        uint32(pid),
		Process:    procName,
	}
	desc := fmt.Sprintf("%s %s:%d -> %s:%d (%s)", proto, localIP, lport, remoteIP, fport, state)
	return pb, desc, true
}

func formatDarwinTCPState(st int32) string {
	switch st {
	case 0:
		return "CLOSED"
	case 1:
		return "LISTEN"
	case 2:
		return "SYN_SENT"
	case 3:
		return "SYN_RCVD"
	case 4:
		return "ESTABLISHED"
	case 5:
		return "CLOSE_WAIT"
	case 6:
		return "FIN_WAIT1"
	case 7:
		return "CLOSING"
	case 8:
		return "LAST_ACK"
	case 9:
		return "FIN_WAIT2"
	case 10:
		return "TIME_WAIT"
	default:
		return "ACTIVE"
	}
}

func inspectDarwinMappedRegions(pid int32) ([]hal.ModuleDetail, []hal.MemoryRegion) {
	seenModules := make(map[string]struct{})
	var mods []hal.ModuleDetail
	var regions []hal.MemoryRegion

	// Probe common macOS executable & dyld shared cache virtual address ranges via proc_regionfilename.
	var pathBuf [1024]byte
	probeStarts := []uint64{0x100000000, 0x102000000, 0x104000000, 0x180000000}
	for _, base := range probeStarts {
		for step := uint64(0); step < 64 && len(regions) < 128; step++ {
			addr := base + step*0x200000
			n := sysLib.procRegionfilename(pid, addr, uintptr(unsafe.Pointer(&pathBuf[0])), uint32(len(pathBuf)))
			if n <= 0 {
				continue
			}
			mapped := string(pathBuf[:n])
			regions = append(regions, hal.MemoryRegion{
				BaseAddress: fmt.Sprintf("0x%x", addr),
				Protection:  "r-x",
				State:       "Mapped",
				MappedFile:  mapped,
			})
			if _, ok := seenModules[mapped]; !ok {
				seenModules[mapped] = struct{}{}
				mods = append(mods, hal.ModuleDetail{
					Name:        mapped,
					Path:        mapped,
					BaseAddress: fmt.Sprintf("0x%x", addr),
				})
			}
		}
	}
	return mods, regions
}

func inspectDarwinSecurityClaims(pid int32) []hal.SecurityClaim {
	var bsd procBsdInfo
	if sysLib.procPidinfo(pid, procPidTBsdInfo, 0, uintptr(unsafe.Pointer(&bsd)), int32(unsafe.Sizeof(bsd))) <= 0 {
		return nil
	}
	return []hal.SecurityClaim{
		{Name: fmt.Sprintf("UID=%d / GID=%d", bsd.UID, bsd.GID), Enabled: true, Kind: "POSIXCredentials"},
		{Name: "RootPrivileged", Enabled: bsd.UID == 0, Kind: "Privilege"},
	}
}

func (p *Provider) ListPorts(ctx context.Context) ([]hal.PortBinding, error) {
	procs, err := p.ListProcesses(ctx)
	if err != nil {
		return nil, err
	}
	var all []hal.PortBinding
	for _, ps := range procs {
		_, ports := inspectDarwinFDs(int32(ps.PID), ps.Name, 0)
		all = append(all, ports...)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].LocalPort != all[j].LocalPort {
			return all[i].LocalPort < all[j].LocalPort
		}
		return all[i].Protocol < all[j].Protocol
	})
	return all, nil
}
