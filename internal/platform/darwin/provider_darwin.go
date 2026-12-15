//go:build darwin

package darwin

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/huntandharden/OverTop/internal/hal"
	"golang.org/x/sys/unix"
)

const (
	processorCpuLoadInfo = 2
	cpuStateUser         = 0
	cpuStateSystem       = 1
	cpuStateIdle         = 2
	cpuStateNice         = 3
	cpuStateMax          = 4

	hostVmInfo64      = 4
	hostVmInfo64Count = 38

	procPidListFDs     = 1
	procPidTaskAllInfo = 2
	procPidTBsdInfo    = 3
	procPidTaskInfo    = 4
	procPidThreadInfo  = 5
	procPidListThreads = 6
	procPidRegionPath  = 8

	procPidFDVnodePathInfo = 2
	procPidFDSocketInfo    = 3

	proxFDTypeVnode  = 1
	proxFDTypeSocket = 2
	proxFDTypePipe   = 6
	proxFDTypeKqueue = 7

	prioDarwinProcess = 3
	prioDarwinBG      = 0x1000
	rusageInfoV2      = 2
)

type machTimebaseInfo struct {
	Numer uint32
	Denom uint32
}

// proc_bsdinfo (136 bytes on 64-bit Darwin)
type procBsdInfo struct {
	Flags       uint32
	Status      uint32
	XStatus     uint32
	PID         uint32
	PPID        uint32
	UID         uint32
	GID         uint32
	RUID        uint32
	RGID        uint32
	SVUID       uint32
	SVGID       uint32
	Rfu1        uint32
	Comm        [16]byte
	Name        [32]byte
	Nfiles      uint32
	PGID        uint32
	JobCount    uint32
	TTYDevice   uint32
	TTYGroup    uint32
	Nice        int32
	StartTvSec  uint64
	StartTvUsec uint64
}

// proc_taskinfo (96 bytes on 64-bit Darwin)
type procTaskInfo struct {
	VirtualSize      uint64
	ResidentSize     uint64
	TotalUser        uint64
	TotalSystem      uint64
	ThreadsUser      uint64
	ThreadsSystem    uint64
	Policy           int32
	Faults           int32
	Pageins          int32
	CowFaults        int32
	MessagesSent     int32
	MessagesReceived int32
	SyscallsMach     int32
	SyscallsUnix     int32
	Csw              int32
	Threadnum        int32
	Numrunning       int32
	Priority         int32
}

// vm_statistics64_data_t
type vmStatistics64 struct {
	FreeCount                          uint32
	ActiveCount                        uint32
	InactiveCount                      uint32
	WireCount                          uint32
	ZeroFillCount                      uint64
	Reactivations                      uint64
	Pageins                            uint64
	Pageouts                           uint64
	Faults                             uint64
	CowFaults                          uint64
	Lookups                            uint64
	Hits                               uint64
	Purges                             uint64
	PurgeableCount                     uint32
	SpeculativeCount                   uint32
	Decompressions                     uint64
	Compressions                       uint64
	Swapins                            uint64
	Swapouts                           uint64
	CompressorPageCount                uint32
	ThrottledCount                     uint32
	ExternalPageCount                  uint32
	InternalPageCount                  uint32
	TotalUncompressedPagesInCompressor uint64
}

type xswUsage struct {
	Total     uint64
	Avail     uint64
	Used      uint64
	Pagesize  int32
	Encrypted bool
}

type coreTicks struct {
	user   uint32
	system uint32
	idle   uint32
	nice   uint32
}

type libSystemFuncs struct {
	once sync.Once
	ok   bool

	machHostSelf      func() uint32
	machTaskSelf      func() uint32
	machTimebaseInfo  func(info *machTimebaseInfo) int32
	hostProcessorInfo func(host uint32, flavor int32, outCount *uint32, outInfo *uintptr, outInfoCnt *uint32) int32
	hostStatistics64  func(host uint32, flavor int32, info uintptr, count *uint32) int32
	vmDeallocate      func(targetTask uint32, address uintptr, size uintptr) int32

	procListallpids    func(buffer uintptr, buffersize int32) int32
	procPidinfo        func(pid int32, flavor int32, arg uint64, buffer uintptr, buffersize int32) int32
	procPidfdinfo      func(pid int32, fd int32, flavor int32, buffer uintptr, buffersize int32) int32
	procPidpath        func(pid int32, buffer uintptr, buffersize uint32) int32
	procPidRusage      func(pid int32, flavor int32, buffer uintptr) int32
	procRegionfilename func(pid int32, address uint64, buffer uintptr, buffersize uint32) int32
	getpriority        func(which int32, who uint32) int32
	setpriority        func(which int32, who uint32, prio int32) int32
}

var sysLib libSystemFuncs

func initLibSystem() bool {
	sysLib.once.Do(func() {
		lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			return
		}
		purego.RegisterLibFunc(&sysLib.machHostSelf, lib, "mach_host_self")
		// mach_task_self() is a macro for the exported Mach port variable.
		port, err := purego.Dlsym(lib, "mach_task_self_")
		if err != nil || port == 0 {
			return
		}
		sysLib.machTaskSelf = func() uint32 { return *(*uint32)(unsafe.Pointer(port)) }
		purego.RegisterLibFunc(&sysLib.machTimebaseInfo, lib, "mach_timebase_info")
		purego.RegisterLibFunc(&sysLib.hostProcessorInfo, lib, "host_processor_info")
		purego.RegisterLibFunc(&sysLib.hostStatistics64, lib, "host_statistics64")
		purego.RegisterLibFunc(&sysLib.vmDeallocate, lib, "vm_deallocate")

		purego.RegisterLibFunc(&sysLib.procListallpids, lib, "proc_listallpids")
		purego.RegisterLibFunc(&sysLib.procPidinfo, lib, "proc_pidinfo")
		purego.RegisterLibFunc(&sysLib.procPidfdinfo, lib, "proc_pidfdinfo")
		purego.RegisterLibFunc(&sysLib.procPidpath, lib, "proc_pidpath")
		purego.RegisterLibFunc(&sysLib.procPidRusage, lib, "proc_pid_rusage")
		purego.RegisterLibFunc(&sysLib.procRegionfilename, lib, "proc_regionfilename")
		purego.RegisterLibFunc(&sysLib.getpriority, lib, "getpriority")
		purego.RegisterLibFunc(&sysLib.setpriority, lib, "setpriority")
		sysLib.ok = true
	})
	return sysLib.ok
}

// Provider implements hal.Provider on macOS (Apple Silicon & Intel) via native Mach/libproc/IOKit APIs.
type Provider struct {
	mu sync.Mutex

	timebase  machTimebaseInfo
	pCores    int
	eCores    int
	prevCores []coreTicks
	prevTime  time.Time
	prevNetRx uint64
	prevNetTx uint64
	prevDiskR uint64
	prevDiskW uint64

	uidCache   map[uint32]string
	throttlers map[uint32]context.CancelFunc
}

func NewProvider() *Provider {
	initLibSystem()
	p := &Provider{
		timebase:   machTimebaseInfo{Numer: 1, Denom: 1},
		uidCache:   make(map[uint32]string),
		throttlers: make(map[uint32]context.CancelFunc),
	}
	if sysLib.ok {
		sysLib.machTimebaseInfo(&p.timebase)
		if p.timebase.Denom == 0 {
			p.timebase.Denom = 1
		}
	}
	p.pCores, p.eCores = detectAppleHybridCores()
	p.prevCores, _ = queryDarwinCoreTicks()
	p.prevNetRx, p.prevNetTx = queryDarwinNetBytes()
	p.prevTime = time.Now()
	return p
}

func (p *Provider) Name() string {
	return "darwin-mach"
}

func (p *Provider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for pid, cancel := range p.throttlers {
		cancel()
		_ = unix.Kill(int(pid), syscall.SIGCONT)
		delete(p.throttlers, pid)
	}
	return nil
}

func (p *Provider) SampleSystem(ctx context.Context) (*hal.SystemSample, error) {
	now := time.Now()
	hostname, _ := os.Hostname()

	currTicks, err := queryDarwinCoreTicks()
	if err != nil {
		currTicks = make([]coreTicks, runtime.NumCPU())
	}
	netRx, netTx := queryDarwinNetBytes()
	diskR, diskW := p.estimateAggregateProcessDiskIO(ctx)

	p.mu.Lock()
	elapsed := now.Sub(p.prevTime).Seconds()
	cores := make([]hal.CoreSample, len(currTicks))
	var sumCPU float64

	for i, cur := range currTicks {
		var usage, userPct, kernPct float64
		if i < len(p.prevCores) {
			prev := p.prevCores[i]
			dUser := float64(cur.user-prev.user) + float64(cur.nice-prev.nice)
			dSys := float64(cur.system - prev.system)
			dIdle := float64(cur.idle - prev.idle)
			dTotal := dUser + dSys + dIdle
			if dTotal > 0 {
				usage = clampDarwinPct(((dUser + dSys) / dTotal) * 100.0)
				userPct = clampDarwinPct((dUser / dTotal) * 100.0)
				kernPct = clampDarwinPct((dSys / dTotal) * 100.0)
			}
		}
		// On Apple Silicon, efficiency cores are typically indexed first or according to perflevel1;
		// when both P and E cores exist, mark the E-core partition.
		isEff := p.eCores > 0 && i < p.eCores
		cores[i] = hal.CoreSample{
			Index:         i,
			UsagePercent:  usage,
			UserPercent:   userPct,
			KernelPercent: kernPct,
			IsEfficiency:  isEff,
		}
		sumCPU += usage
	}

	var netRxRate, netTxRate, diskRRate, diskWRate float64
	if elapsed > 0.05 {
		if netRx >= p.prevNetRx {
			netRxRate = float64(netRx-p.prevNetRx) / elapsed
		}
		if netTx >= p.prevNetTx {
			netTxRate = float64(netTx-p.prevNetTx) / elapsed
		}
		if diskR >= p.prevDiskR && p.prevDiskR > 0 {
			diskRRate = float64(diskR-p.prevDiskR) / elapsed
		}
		if diskW >= p.prevDiskW && p.prevDiskW > 0 {
			diskWRate = float64(diskW-p.prevDiskW) / elapsed
		}
	}

	p.prevCores = currTicks
	p.prevNetRx = netRx
	p.prevNetTx = netTx
	p.prevDiskR = diskR
	p.prevDiskW = diskW
	p.prevTime = now
	p.mu.Unlock()

	var totalCPU float64
	if len(cores) > 0 {
		totalCPU = sumCPU / float64(len(cores))
	}

	return &hal.SystemSample{
		Timestamp:       now,
		OS:              "darwin",
		Arch:            runtime.GOARCH,
		Hostname:        hostname,
		UptimeSeconds:   queryDarwinUptime(),
		CPUTotalPercent: totalCPU,
		Cores:           cores,
		Memory:          queryDarwinMemory(),
		Disk: hal.DiskIOStats{
			ReadBytesTotal:   diskR,
			WriteBytesTotal:  diskW,
			ReadBytesPerSec:  diskRRate,
			WriteBytesPerSec: diskWRate,
		},
		Network: hal.NetIOStats{
			RxBytesTotal:  netRx,
			TxBytesTotal:  netTx,
			RxBytesPerSec: netRxRate,
			TxBytesPerSec: netTxRate,
		},
		GPUs: queryDarwinGPUs(),
	}, nil
}

func (p *Provider) ListProcesses(ctx context.Context) ([]hal.ProcessSnapshot, error) {
	if !initLibSystem() {
		return nil, fmt.Errorf("libSystem.B.dylib unavailable")
	}

	count := sysLib.procListallpids(0, 0)
	if count <= 0 {
		count = 1024
	}
	pids := make([]int32, count+128)
	nBytes := sysLib.procListallpids(uintptr(unsafe.Pointer(&pids[0])), int32(len(pids)*4))
	if nBytes <= 0 {
		return nil, fmt.Errorf("proc_listallpids returned %d", nBytes)
	}
	// Note: proc_listallpids returns number of PIDs (or byte count depending on XNU wrapper; cap safely).
	numPids := int(nBytes)
	if numPids > len(pids) {
		numPids = len(pids)
	}

	out := make([]hal.ProcessSnapshot, 0, numPids)
	seen := make(map[uint32]struct{}, numPids)

	for i := 0; i < numPids; i++ {
		rawPid := pids[i]
		if rawPid <= 0 {
			continue
		}
		pid := uint32(rawPid)
		if _, dup := seen[pid]; dup {
			continue
		}
		seen[pid] = struct{}{}

		var bsd procBsdInfo
		got := sysLib.procPidinfo(rawPid, procPidTBsdInfo, 0, uintptr(unsafe.Pointer(&bsd)), int32(unsafe.Sizeof(bsd)))
		if got != int32(unsafe.Sizeof(bsd)) {
			continue
		}

		name := cString(bsd.Name[:])
		if name == "" {
			name = cString(bsd.Comm[:])
		}

		var pathBuf [4096]byte
		var exePath string
		if pathLen := sysLib.procPidpath(rawPid, uintptr(unsafe.Pointer(&pathBuf[0])), uint32(len(pathBuf))); pathLen > 0 {
			exePath = string(pathBuf[:pathLen])
			if name == "" {
				name = filepath.Base(exePath)
			}
		}

		ps := hal.ProcessSnapshot{
			PID:         pid,
			PPID:        bsd.PPID,
			Name:        name,
			AppName:     deriveMacAppName(name, exePath),
			ExePath:     exePath,
			CommandLine: queryDarwinCmdline(rawPid, exePath),
			Username:    p.lookupUID(bsd.UID),
			Status:      mapDarwinProcStatus(bsd.Status),
			StartTime:   time.Unix(int64(bsd.StartTvSec), int64(bsd.StartTvUsec)*1000),
			Priority:    hal.PriorityNormal,
			IsProtected: isProtectedMacProcess(pid, name),
		}

		var ti procTaskInfo
		if sysLib.procPidinfo(rawPid, procPidTaskInfo, 0, uintptr(unsafe.Pointer(&ti)), int32(unsafe.Sizeof(ti))) > 0 {
			ps.WorkingSetBytes = ti.ResidentSize
			ps.PrivateBytes = ti.ResidentSize
			ps.VirtualBytes = ti.VirtualSize
			ps.CPUTimeUserNs = p.machTicksToNs(ti.TotalUser)
			ps.CPUTimeKernelNs = p.machTicksToNs(ti.TotalSystem)
			if ti.Threadnum > 0 {
				ps.ThreadCount = uint32(ti.Threadnum)
			}
		}

		// rusage_info_v2 (160 bytes) provides physical footprint and disk I/O read/write bytes!
		var rusageBuf [256]byte
		if sysLib.procPidRusage(rawPid, rusageInfoV2, uintptr(unsafe.Pointer(&rusageBuf[0]))) == 0 {
			physFootprint := binary.LittleEndian.Uint64(rusageBuf[72:80])
			diskRead := binary.LittleEndian.Uint64(rusageBuf[144:152])
			diskWrite := binary.LittleEndian.Uint64(rusageBuf[152:160])
			if physFootprint > 0 {
				ps.PrivateBytes = physFootprint
			}
			ps.IOReadBytes = diskRead
			ps.IOWriteBytes = diskWrite
		}

		if niceVal, err := unix.Getpriority(unix.PRIO_PROCESS, int(rawPid)); err == nil {
			ps.Priority = mapUnixNice(niceVal)
		}
		if sysLib.getpriority(prioDarwinProcess, pid) == 1 {
			ps.IsEcoMode = true
		}

		out = append(out, ps)
	}
	return out, nil
}

func (p *Provider) estimateAggregateProcessDiskIO(ctx context.Context) (readSum, writeSum uint64) {
	if !initLibSystem() {
		return 0, 0
	}
	var pids [1024]int32
	n := sysLib.procListallpids(uintptr(unsafe.Pointer(&pids[0])), int32(len(pids)*4))
	if n <= 0 {
		return 0, 0
	}
	if int(n) > len(pids) {
		n = int32(len(pids))
	}
	var rusageBuf [256]byte
	for i := int32(0); i < n; i++ {
		if pids[i] <= 0 {
			continue
		}
		if sysLib.procPidRusage(pids[i], rusageInfoV2, uintptr(unsafe.Pointer(&rusageBuf[0]))) == 0 {
			readSum += binary.LittleEndian.Uint64(rusageBuf[144:152])
			writeSum += binary.LittleEndian.Uint64(rusageBuf[152:160])
		}
	}
	return readSum, writeSum
}

func (p *Provider) machTicksToNs(ticks uint64) uint64 {
	return (ticks * uint64(p.timebase.Numer)) / uint64(p.timebase.Denom)
}

func (p *Provider) lookupUID(uid uint32) string {
	p.mu.Lock()
	if name, ok := p.uidCache[uid]; ok {
		p.mu.Unlock()
		return name
	}
	p.mu.Unlock()

	name := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(name); err == nil && u.Username != "" {
		name = u.Username
	}
	p.mu.Lock()
	p.uidCache[uid] = name
	p.mu.Unlock()
	return name
}

func queryDarwinCoreTicks() ([]coreTicks, error) {
	if !initLibSystem() {
		return nil, fmt.Errorf("libSystem unavailable")
	}
	var numCPUs uint32
	var cpuInfoPtr uintptr
	var numInfo uint32
	host := sysLib.machHostSelf()
	kr := sysLib.hostProcessorInfo(host, processorCpuLoadInfo, &numCPUs, &cpuInfoPtr, &numInfo)
	if kr != 0 || cpuInfoPtr == 0 || numCPUs == 0 {
		return nil, fmt.Errorf("host_processor_info kr=%d", kr)
	}
	defer sysLib.vmDeallocate(sysLib.machTaskSelf(), cpuInfoPtr, uintptr(numInfo)*4)

	rawSlice := unsafe.Slice((*uint32)(unsafe.Pointer(cpuInfoPtr)), int(numCPUs)*cpuStateMax)
	out := make([]coreTicks, int(numCPUs))
	for i := 0; i < int(numCPUs); i++ {
		base := i * cpuStateMax
		out[i] = coreTicks{
			user:   rawSlice[base+cpuStateUser],
			system: rawSlice[base+cpuStateSystem],
			idle:   rawSlice[base+cpuStateIdle],
			nice:   rawSlice[base+cpuStateNice],
		}
	}
	return out, nil
}

func queryDarwinMemory() hal.MemoryStats {
	total, _ := unix.SysctlUint64("hw.memsize")
	pageSize := uint64(unix.Getpagesize())

	var used, avail, cached uint64
	if initLibSystem() {
		var vm vmStatistics64
		count := uint32(hostVmInfo64Count)
		kr := sysLib.hostStatistics64(sysLib.machHostSelf(), hostVmInfo64, uintptr(unsafe.Pointer(&vm)), &count)
		if kr == 0 {
			active := uint64(vm.ActiveCount) * pageSize
			wired := uint64(vm.WireCount) * pageSize
			compressed := uint64(vm.CompressorPageCount) * pageSize
			cached = (uint64(vm.ExternalPageCount) + uint64(vm.PurgeableCount)) * pageSize
			used = active + wired + compressed
			if total > used {
				avail = total - used
			}
		}
	}

	var usedPct float64
	if total > 0 {
		usedPct = (float64(used) / float64(total)) * 100.0
	}

	var swapTotal, swapUsed uint64
	if rawSwap, err := unix.SysctlRaw("vm.swapusage"); err == nil && uintptr(len(rawSwap)) >= unsafe.Sizeof(xswUsage{}) {
		sw := (*xswUsage)(unsafe.Pointer(&rawSwap[0]))
		swapTotal = sw.Total
		swapUsed = sw.Used
	}

	pressure := "normal"
	if lvl, err := unix.SysctlUint32("kern.memorystatus_vm_pressure_level"); err == nil {
		switch lvl {
		case 4:
			pressure = "critical"
		case 2:
			pressure = "warn"
		}
	} else if usedPct >= 90 {
		pressure = "critical"
	} else if usedPct >= 80 {
		pressure = "warn"
	}

	return hal.MemoryStats{
		TotalBytes:     total,
		UsedBytes:      used,
		AvailableBytes: avail,
		CachedBytes:    cached,
		UsedPercent:    usedPct,
		SwapTotalBytes: swapTotal,
		SwapUsedBytes:  swapUsed,
		PressureLevel:  pressure,
	}
}

func queryDarwinNetBytes() (rxTotal, txTotal uint64) {
	// CTL_NET=4, PF_ROUTE=17, 0, 0, NET_RT_IFLIST2=6, 0
	mib := []int32{4, 17, 0, 0, 6, 0}
	var needed uintptr
	_, _, errno := unix.Syscall6(
		unix.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])),
		uintptr(len(mib)),
		0,
		uintptr(unsafe.Pointer(&needed)),
		0,
		0,
	)
	if errno != 0 || needed == 0 {
		return 0, 0
	}
	buf := make([]byte, needed)
	_, _, errno = unix.Syscall6(
		unix.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])),
		uintptr(len(mib)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&needed)),
		0,
		0,
	)
	if errno != 0 {
		return 0, 0
	}

	const rtmIfInfo2 = 0x12
	const iffLoopback = 0x8
	pos := 0
	limit := int(needed)
	for pos+16 <= limit {
		msgLen := int(binary.LittleEndian.Uint16(buf[pos : pos+2]))
		if msgLen <= 0 || pos+msgLen > limit {
			break
		}
		msgType := buf[pos+3]
		if msgType == rtmIfInfo2 && msgLen >= 112 {
			flags := int32(binary.LittleEndian.Uint32(buf[pos+8 : pos+12]))
			if (flags & iffLoopback) == 0 {
				// In if_msghdr2 on 64-bit Darwin, if_data64 starts at offset 32;
				// ifi_ibytes is at if_data64+40 (pos+72), ifi_obytes at if_data64+48 (pos+80).
				rxTotal += binary.LittleEndian.Uint64(buf[pos+72 : pos+80])
				txTotal += binary.LittleEndian.Uint64(buf[pos+80 : pos+88])
			}
		}
		pos += msgLen
	}
	return rxTotal, txTotal
}

func queryDarwinUptime() uint64 {
	tv, err := unix.SysctlTimeval("kern.boottime")
	if err != nil || tv.Sec <= 0 {
		return 0
	}
	now := time.Now().Unix()
	if now > tv.Sec {
		return uint64(now - tv.Sec)
	}
	return 0
}

func queryDarwinCmdline(pid int32, fallback string) string {
	// CTL_KERN=1, KERN_PROCARGS2=49
	mib := []int32{1, 49, pid}
	var size uintptr = 4096
	buf := make([]byte, size)
	_, _, errno := unix.Syscall6(
		unix.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])),
		uintptr(len(mib)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		0,
	)
	if errno != 0 || size <= 4 {
		return fallback
	}
	raw := buf[:size]
	argc := int(binary.LittleEndian.Uint32(raw[0:4]))
	pos := 4
	// Skip exec_path + trailing NUL padding
	for pos < len(raw) && raw[pos] != 0 {
		pos++
	}
	for pos < len(raw) && raw[pos] == 0 {
		pos++
	}
	var args []string
	for pos < len(raw) && len(args) < argc {
		end := pos
		for end < len(raw) && raw[end] != 0 {
			end++
		}
		if end > pos {
			args = append(args, string(raw[pos:end]))
		}
		pos = end + 1
	}
	if len(args) == 0 {
		return fallback
	}
	return strings.Join(args, " ")
}

func detectAppleHybridCores() (pCores, eCores int) {
	p0, err0 := unix.SysctlUint32("hw.perflevel0.logicalcpu")
	p1, err1 := unix.SysctlUint32("hw.perflevel1.logicalcpu")
	if err0 == nil && err1 == nil {
		return int(p0), int(p1)
	}
	return runtime.NumCPU(), 0
}

func deriveMacAppName(name, fullPath string) string {
	if idx := strings.Index(fullPath, ".app/"); idx != -1 {
		prefix := fullPath[:idx]
		return filepath.Base(prefix)
	}
	return name
}

func mapDarwinProcStatus(st uint32) string {
	switch st {
	case 1:
		return "idle"
	case 2:
		return "running"
	case 3:
		return "sleeping"
	case 4:
		return "suspended"
	case 5:
		return "zombie"
	default:
		return "running"
	}
}

func mapUnixNice(nice int) hal.PriorityClass {
	switch {
	case nice >= 15:
		return hal.PriorityIdle
	case nice > 0:
		return hal.PriorityBelowNormal
	case nice == 0:
		return hal.PriorityNormal
	case nice >= -10:
		return hal.PriorityAboveNormal
	default:
		return hal.PriorityHigh
	}
}

func isProtectedMacProcess(pid uint32, name string) bool {
	if pid <= 1 {
		return true
	}
	switch name {
	case "kernel_task", "launchd", "WindowServer", "loginwindow", "opendirectoryd", "overtop", "otop":
		return true
	}
	return false
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx != -1 {
		return string(b[:idx])
	}
	return string(b)
}

func clampDarwinPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
