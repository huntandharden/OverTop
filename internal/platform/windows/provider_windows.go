//go:build windows

package windows

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/huntandharden/OverTop/internal/hal"
	"golang.org/x/sys/windows"
)

var (
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")
	modNtdll    = windows.NewLazySystemDLL("ntdll.dll")
	modPsapi    = windows.NewLazySystemDLL("psapi.dll")
	modUser32   = windows.NewLazySystemDLL("user32.dll")
	modAdvapi32 = windows.NewLazySystemDLL("advapi32.dll")
	modIphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")
	modPowrprof = windows.NewLazySystemDLL("powrprof.dll")
	modDxgi     = windows.NewLazySystemDLL("dxgi.dll")

	procGlobalMemoryStatusEx             = modKernel32.NewProc("GlobalMemoryStatusEx")
	procGetTickCount64                   = modKernel32.NewProc("GetTickCount64")
	procGetProcessIoCounters             = modKernel32.NewProc("GetProcessIoCounters")
	procGetProcessHandleCount            = modKernel32.NewProc("GetProcessHandleCount")
	procGetProcessAffinityMask           = modKernel32.NewProc("GetProcessAffinityMask")
	procSetProcessAffinityMask           = modKernel32.NewProc("SetProcessAffinityMask")
	procGetProcessInformation            = modKernel32.NewProc("GetProcessInformation")
	procSetProcessInformation            = modKernel32.NewProc("SetProcessInformation")
	procK32GetProcessMemoryInfo          = modKernel32.NewProc("K32GetProcessMemoryInfo")
	procK32GetPerformanceInfo            = modKernel32.NewProc("K32GetPerformanceInfo")
	procK32EmptyWorkingSet               = modKernel32.NewProc("K32EmptyWorkingSet")
	procK32GetMappedFileNameW            = modKernel32.NewProc("K32GetMappedFileNameW")
	procGetSystemPowerStatus             = modKernel32.NewProc("GetSystemPowerStatus")
	procGetThreadDescription             = modKernel32.NewProc("GetThreadDescription")
	procGetThreadPriority                = modKernel32.NewProc("GetThreadPriority")
	procGetThreadTimes                   = modKernel32.NewProc("GetThreadTimes")
	procGetLogicalProcessorInformationEx = modKernel32.NewProc("GetLogicalProcessorInformationEx")

	procNtQuerySystemInformation = modNtdll.NewProc("NtQuerySystemInformation")
	procNtSuspendProcess         = modNtdll.NewProc("NtSuspendProcess")
	procNtResumeProcess          = modNtdll.NewProc("NtResumeProcess")

	procGetForegroundWindow      = modUser32.NewProc("GetForegroundWindow")
	procGetWindowThreadProcessId = modUser32.NewProc("GetWindowThreadProcessId")

	procOpenThreadWaitChainSession  = modAdvapi32.NewProc("OpenThreadWaitChainSession")
	procCloseThreadWaitChainSession = modAdvapi32.NewProc("CloseThreadWaitChainSession")
	procGetThreadWaitChain          = modAdvapi32.NewProc("GetThreadWaitChain")
	procLookupPrivilegeNameW        = modAdvapi32.NewProc("LookupPrivilegeNameW")

	procGetIfTable          = modIphlpapi.NewProc("GetIfTable")
	procGetExtendedTcpTable = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modIphlpapi.NewProc("GetExtendedUdpTable")

	procCallNtPowerInformation = modPowrprof.NewProc("CallNtPowerInformation")
	procCreateDXGIFactory1     = modDxgi.NewProc("CreateDXGIFactory1")
)

const (
	systemProcessorPerformanceInformation = 8
	systemExtendedHandleInformation       = 64

	processPowerThrottlingInfoClass      = 4
	processPowerThrottlingCurrentVersion = 1
	processPowerThrottlingExecutionSpeed = 0x1

	ioctlDiskPerformance = 0x00070020
)

type systemProcessorPerformanceInfo struct {
	IdleTime       int64
	KernelTime     int64
	UserTime       int64
	DpcTime        int64
	InterruptTime  int64
	InterruptCount uint32
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

type performanceInformation struct {
	Cb                uint32
	CommitTotal       uintptr
	CommitLimit       uintptr
	CommitPeak        uintptr
	PhysicalTotal     uintptr
	PhysicalAvailable uintptr
	SystemCache       uintptr
	KernelTotal       uintptr
	KernelPaged       uintptr
	KernelNonpaged    uintptr
	PageSize          uintptr
	HandleCount       uint32
	ProcessCount      uint32
	ThreadCount       uint32
}

type processMemoryCountersEx struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
	PrivateUsage               uintptr
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type processPowerThrottlingState struct {
	Version     uint32
	ControlMask uint32
	StateMask   uint32
}

type diskPerformance struct {
	BytesRead           int64
	BytesWritten        int64
	ReadTime            int64
	WriteTime           int64
	IdleTime            int64
	ReadCount           uint32
	WriteCount          uint32
	QueueDepth          uint32
	SplitCount          uint32
	QueryTime           int64
	StorageDeviceNumber uint32
	StorageManagerName  [8]uint16
}

// Provider implements hal.Provider for Windows 10/11 using direct Win32 & NT APIs.
type Provider struct {
	mu         sync.Mutex
	listMu     sync.Mutex // owns processBuf and serializes process snapshots
	processBuf []byte

	prevCores []systemProcessorPerformanceInfo
	prevTime  time.Time
	prevDiskR uint64
	prevDiskW uint64
	prevNetRx uint64
	prevNetTx uint64

	sidCache   map[string]string
	jobHandles map[uint32]windows.Handle
	efficiency map[int]bool

	// static per-process facts (path/start/user/app) keyed by PID, validated by creation time
	statics map[uint32]procStatic
	tick    uint64 // incremented per ListProcesses call (used to stagger slow-field refresh)
	// GPUs and physical drive handles are queried/opened once, not on every sample
	gpuOnce  sync.Once
	gpuCache []hal.GPUStats
}

type procStatic struct {
	create   windows.Filetime
	exePath  string
	appName  string
	username string
	start    time.Time

	// slow-changing attributes, refreshed every few samples
	prio     hal.PriorityClass
	affinity uint64
	eco      bool
	handles  uint32
}

// NewProvider initializes the Windows native system provider.
func NewProvider() *Provider {
	p := &Provider{
		sidCache:   make(map[string]string),
		statics:    make(map[uint32]procStatic),
		jobHandles: make(map[uint32]windows.Handle),
		efficiency: detectHybridEfficiencyCores(),
	}
	// Prime initial CPU/IO counters so the very first delta calculation has a baseline.
	p.prevCores, _ = queryCoreTimes()
	p.prevDiskR, p.prevDiskW = queryAggregateDiskBytes()
	p.prevNetRx, p.prevNetTx = queryAggregateNetBytes()
	p.prevTime = time.Now()
	return p
}

func (p *Provider) Name() string {
	return "windows-nt"
}

var (
	hostOnce sync.Once
	hostName string
)

func cachedHostname() string {
	hostOnce.Do(func() { hostName, _ = os.Hostname() })
	return hostName
}

// cachedGPUs enumerates DXGI adapters once; static identity/VRAM never changes during a session.
func (p *Provider) cachedGPUs() []hal.GPUStats {
	p.gpuOnce.Do(func() { p.gpuCache = queryDXGIGPUs() })
	return p.gpuCache
}

func (p *Provider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for pid, h := range p.jobHandles {
		_ = windows.CloseHandle(h)
		delete(p.jobHandles, pid)
	}
	return nil
}

func (p *Provider) SampleSystem(ctx context.Context) (*hal.SystemSample, error) {
	now := time.Now()
	hostname := cachedHostname()
	uptimeTicks, _, _ := procGetTickCount64.Call()

	currCores, err := queryCoreTimes()
	if err != nil {
		return nil, err
	}
	freqs := queryCoreFrequencies(len(currCores))
	diskR, diskW := queryAggregateDiskBytes()
	netRx, netTx := queryAggregateNetBytes()

	p.mu.Lock()
	elapsed := now.Sub(p.prevTime).Seconds()
	cores := make([]hal.CoreSample, len(currCores))
	var totalSum float64

	for i, cur := range currCores {
		var usage, userPct, kernPct float64
		if i < len(p.prevCores) {
			prev := p.prevCores[i]
			dIdle := float64(cur.IdleTime - prev.IdleTime)
			// Note: In SystemProcessorPerformanceInformation, KernelTime includes IdleTime.
			dKernTotal := float64(cur.KernelTime - prev.KernelTime)
			dUser := float64(cur.UserTime - prev.UserTime)
			dTotal := dKernTotal + dUser
			if dTotal > 0 {
				dBusyKern := dKernTotal - dIdle
				if dBusyKern < 0 {
					dBusyKern = 0
				}
				usage = clampPercent(((dTotal - dIdle) / dTotal) * 100.0)
				userPct = clampPercent((dUser / dTotal) * 100.0)
				kernPct = clampPercent((dBusyKern / dTotal) * 100.0)
			}
		}
		var freq uint32
		if i < len(freqs) {
			freq = freqs[i]
		}
		cores[i] = hal.CoreSample{
			Index:         i,
			UsagePercent:  usage,
			UserPercent:   userPct,
			KernelPercent: kernPct,
			FrequencyMHz:  freq,
			IsEfficiency:  p.efficiency[i],
		}
		totalSum += usage
	}

	var diskReadRate, diskWriteRate, netRxRate, netTxRate float64
	if elapsed > 0.05 {
		if diskR >= p.prevDiskR {
			diskReadRate = float64(diskR-p.prevDiskR) / elapsed
		}
		if diskW >= p.prevDiskW {
			diskWriteRate = float64(diskW-p.prevDiskW) / elapsed
		}
		if netRx >= p.prevNetRx {
			netRxRate = float64(netRx-p.prevNetRx) / elapsed
		}
		if netTx >= p.prevNetTx {
			netTxRate = float64(netTx-p.prevNetTx) / elapsed
		}
	}

	p.prevCores = currCores
	p.prevDiskR = diskR
	p.prevDiskW = diskW
	p.prevNetRx = netRx
	p.prevNetTx = netTx
	p.prevTime = now
	p.mu.Unlock()

	var totalCPU float64
	if len(cores) > 0 {
		totalCPU = totalSum / float64(len(cores))
	}

	mem := queryMemoryStats()
	gpus := p.cachedGPUs()

	return &hal.SystemSample{
		Timestamp:       now,
		OS:              "windows",
		Arch:            runtime.GOARCH,
		Hostname:        hostname,
		UptimeSeconds:   uint64(uptimeTicks) / 1000,
		CPUTotalPercent: totalCPU,
		Cores:           cores,
		Memory:          mem,
		Disk: hal.DiskIOStats{
			ReadBytesTotal:   diskR,
			WriteBytesTotal:  diskW,
			ReadBytesPerSec:  diskReadRate,
			WriteBytesPerSec: diskWriteRate,
		},
		Network: hal.NetIOStats{
			RxBytesTotal:  netRx,
			TxBytesTotal:  netTx,
			RxBytesPerSec: netRxRate,
			TxBytesPerSec: netTxRate,
		},
		GPUs:          gpus,
		ForegroundPID: getForegroundPID(),
	}, nil
}

func (p *Provider) ListProcesses(ctx context.Context) ([]hal.ProcessSnapshot, error) {
	p.listMu.Lock()
	defer p.listMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.tick++
	capacity := max(256, len(p.statics)+32)
	p.mu.Unlock()
	fgPID := getForegroundPID()
	out, ok := p.bulkProcesses(ctx, fgPID, capacity)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !ok {
		var err error
		out, err = p.toolhelpProcesses(ctx, fgPID, capacity)
		if err != nil {
			return out, err
		}
	}
	p.trimStaticCache(out)
	return out, nil
}

func (p *Provider) toolhelpProcesses(ctx context.Context, fgPID uint32, capacity int) ([]hal.ProcessSnapshot, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil, fmt.Errorf("Process32First: %w", err)
	}

	out := make([]hal.ProcessSnapshot, 0, capacity)
	for {
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		default:
		}

		pid := pe.ProcessID
		name := windows.UTF16ToString(pe.ExeFile[:])
		if pid == 0 && name == "" {
			name = "System Idle Process"
		}

		ps := hal.ProcessSnapshot{
			PID:  pid,
			PPID: pe.ParentProcessID,
			Name: name,

			Status:       "running",
			ThreadCount:  pe.Threads,
			Priority:     hal.PriorityNormal,
			IsForeground: pid != 0 && pid == fgPID,
			IsProtected:  isProtectedWindowsProcess(pid, name),
		}

		if pid > 4 {
			p.enrichProcess(&ps)
		}

		if ps.AppName == "" {
			ps.AppName = deriveAppName(name, "")
		}
		out = append(out, ps)

		pe.Size = uint32(unsafe.Sizeof(pe))
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}

	return out, nil
}

func (p *Provider) trimStaticCache(out []hal.ProcessSnapshot) {
	// Drop static-info entries of exited processes so the cache cannot grow unbounded.
	p.mu.Lock()
	if len(p.statics) > len(out)+64 {
		alive := make(map[uint32]struct{}, len(out))
		for i := range out {
			alive[out[i].PID] = struct{}{}
		}
		for pid := range p.statics {
			if _, ok := alive[pid]; !ok {
				delete(p.statics, pid)
			}
		}
	}
	p.mu.Unlock()
}

func (p *Provider) enrichProcess(ps *hal.ProcessSnapshot) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, ps.PID)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)

	// CPU times & creation timestamp (also validates the static-info cache against PID reuse)
	var createFT, exitFT, kernelFT, userFT windows.Filetime
	haveTimes := windows.GetProcessTimes(h, &createFT, &exitFT, &kernelFT, &userFT) == nil
	if haveTimes {
		ps.StartTime = time.Unix(0, createFT.Nanoseconds())
		ps.CPUTimeKernelNs = filetimeToDurationNs(kernelFT)
		ps.CPUTimeUserNs = filetimeToDurationNs(userFT)
	}

	p.mu.Lock()
	st, cached := p.statics[ps.PID]
	tick := p.tick
	p.mu.Unlock()
	if cached && haveTimes && st.create == createFT {
		ps.ExePath = st.exePath
		ps.AppName = st.appName
		ps.Username = st.username
	} else {
		var pathBuf [windows.MAX_PATH * 2]uint16
		pathLen := uint32(len(pathBuf))
		if err := windows.QueryFullProcessImageName(h, 0, &pathBuf[0], &pathLen); err == nil && pathLen > 0 {
			ps.ExePath = windows.UTF16ToString(pathBuf[:pathLen])
			ps.AppName = deriveAppName(ps.Name, ps.ExePath)
		}
		if ps.AppName == "" {
			ps.AppName = deriveAppName(ps.Name, "")
		}
		ps.Username = p.lookupProcessUser(h)
		if haveTimes {
			p.mu.Lock()
			p.statics[ps.PID] = procStatic{create: createFT, exePath: ps.ExePath, appName: ps.AppName, username: ps.Username, start: ps.StartTime}
			p.mu.Unlock()
		}
	}

	// Memory counters
	var memCounters processMemoryCountersEx
	memCounters.CB = uint32(unsafe.Sizeof(memCounters))
	r1, _, _ := procK32GetProcessMemoryInfo.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&memCounters)),
		uintptr(memCounters.CB),
	)
	if r1 != 0 {
		ps.WorkingSetBytes = uint64(memCounters.WorkingSetSize)
		ps.PrivateBytes = uint64(memCounters.PrivateUsage)
		ps.VirtualBytes = uint64(memCounters.PagefileUsage)
	}

	// I/O counters
	var ioC ioCounters
	if r, _, _ := procGetProcessIoCounters.Call(uintptr(h), uintptr(unsafe.Pointer(&ioC))); r != 0 {
		ps.IOReadBytes = ioC.ReadTransferCount
		ps.IOWriteBytes = ioC.WriteTransferCount
	}

	// Slow-changing attributes (priority, affinity, EcoQoS, handle count) are refreshed every
	// 4th sample per process (staggered by PID) instead of 5 extra syscalls per process per tick.
	refreshSlow := !cached || !haveTimes || st.create != createFT || refreshDue(tick, ps.PID)
	if refreshSlow {
		var hCount uint32
		if r, _, _ := procGetProcessHandleCount.Call(uintptr(h), uintptr(unsafe.Pointer(&hCount))); r != 0 {
			ps.HandleCount = hCount
		}
		ps.Priority = hal.PriorityNormal
		if prio, err := windows.GetPriorityClass(h); err == nil {
			ps.Priority = mapWinPriority(prio)
		}
		var procMask, sysMask uintptr
		if r, _, _ := procGetProcessAffinityMask.Call(uintptr(h), uintptr(unsafe.Pointer(&procMask)), uintptr(unsafe.Pointer(&sysMask))); r != 0 {
			ps.AffinityMask = uint64(procMask)
		}
		var throttle processPowerThrottlingState
		throttle.Version = processPowerThrottlingCurrentVersion
		if r, _, _ := procGetProcessInformation.Call(
			uintptr(h),
			processPowerThrottlingInfoClass,
			uintptr(unsafe.Pointer(&throttle)),
			unsafe.Sizeof(throttle),
		); r != 0 {
			if (throttle.ControlMask&processPowerThrottlingExecutionSpeed) != 0 &&
				(throttle.StateMask&processPowerThrottlingExecutionSpeed) != 0 {
				ps.IsEcoMode = true
			}
		}
		if haveTimes {
			p.mu.Lock()
			if cur, ok := p.statics[ps.PID]; ok && cur.create == createFT {
				cur.prio, cur.affinity, cur.eco, cur.handles = ps.Priority, ps.AffinityMask, ps.IsEcoMode, ps.HandleCount
				p.statics[ps.PID] = cur
			}
			p.mu.Unlock()
		}
	} else {
		ps.Priority, ps.AffinityMask, ps.IsEcoMode, ps.HandleCount = st.prio, st.affinity, st.eco, st.handles
	}
}

func (p *Provider) lookupProcessUser(proc windows.Handle) string {
	var tok windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &tok); err != nil {
		return ""
	}
	defer tok.Close()

	tu, err := tok.GetTokenUser()
	if err != nil || tu.User.Sid == nil {
		return ""
	}
	sidStr := tu.User.Sid.String()

	p.mu.Lock()
	if cached, ok := p.sidCache[sidStr]; ok {
		p.mu.Unlock()
		return cached
	}
	p.mu.Unlock()

	account, domain, _, err := tu.User.Sid.LookupAccount("")
	var formatted string
	if err == nil {
		if domain != "" {
			formatted = domain + `\` + account
		} else {
			formatted = account
		}
	} else {
		formatted = sidStr
	}

	p.mu.Lock()
	p.sidCache[sidStr] = formatted
	p.mu.Unlock()
	return formatted
}

func queryCoreTimes() ([]systemProcessorPerformanceInfo, error) {
	numCPU := runtime.NumCPU()
	if numCPU < 1 {
		numCPU = 1
	}
	infos := make([]systemProcessorPerformanceInfo, numCPU)
	bufSize := uint32(uintptr(numCPU) * unsafe.Sizeof(infos[0]))
	var retLen uint32
	r1, _, _ := procNtQuerySystemInformation.Call(
		systemProcessorPerformanceInformation,
		uintptr(unsafe.Pointer(&infos[0])),
		uintptr(bufSize),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r1 != 0 {
		return nil, fmt.Errorf("NtQuerySystemInformation(ProcessorPerformance) status=0x%x", r1)
	}
	actual := int(uintptr(retLen) / unsafe.Sizeof(infos[0]))
	if actual > 0 && actual <= len(infos) {
		infos = infos[:actual]
	}
	return infos, nil
}

type processorPowerInformation struct {
	Number           uint32
	MaxMhz           uint32
	CurrentMhz       uint32
	MhzLimit         uint32
	MaxIdleState     uint32
	CurrentIdleState uint32
}

func queryCoreFrequencies(count int) []uint32 {
	if count <= 0 {
		return nil
	}
	buf := make([]processorPowerInformation, count)
	const processorInformationLevel = 11
	r1, _, _ := procCallNtPowerInformation.Call(
		processorInformationLevel,
		0,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(count)*unsafe.Sizeof(buf[0]),
	)
	if r1 != 0 {
		return nil
	}
	out := make([]uint32, count)
	for i := 0; i < count; i++ {
		out[i] = buf[i].CurrentMhz
	}
	return out
}

func queryMemoryStats() hal.MemoryStats {
	var ms memoryStatusEx
	ms.Length = uint32(unsafe.Sizeof(ms))
	procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))

	var pi performanceInformation
	pi.Cb = uint32(unsafe.Sizeof(pi))
	var cached uint64
	if r, _, _ := procK32GetPerformanceInfo.Call(uintptr(unsafe.Pointer(&pi)), uintptr(pi.Cb)); r != 0 {
		cached = uint64(pi.SystemCache) * uint64(pi.PageSize)
	}

	used := uint64(0)
	if ms.TotalPhys > ms.AvailPhys {
		used = ms.TotalPhys - ms.AvailPhys
	}
	var usedPct float64
	if ms.TotalPhys > 0 {
		usedPct = (float64(used) / float64(ms.TotalPhys)) * 100.0
	}

	var swapTotal, swapUsed uint64
	if ms.TotalPageFile > ms.TotalPhys {
		swapTotal = ms.TotalPageFile - ms.TotalPhys
	}
	if ms.TotalPageFile > ms.AvailPageFile {
		commitUsed := ms.TotalPageFile - ms.AvailPageFile
		if commitUsed > used {
			swapUsed = commitUsed - used
			if swapTotal > 0 && swapUsed > swapTotal {
				swapUsed = swapTotal
			}
		}
	}

	pressure := "normal"
	switch {
	case usedPct >= 90.0:
		pressure = "critical"
	case usedPct >= 80.0:
		pressure = "warn"
	}

	return hal.MemoryStats{
		TotalBytes:     ms.TotalPhys,
		UsedBytes:      used,
		AvailableBytes: ms.AvailPhys,
		CachedBytes:    cached,
		UsedPercent:    usedPct,
		SwapTotalBytes: swapTotal,
		SwapUsedBytes:  swapUsed,
		PressureLevel:  pressure,
	}
}

var (
	diskOnce    sync.Once
	diskHandles []windows.Handle
)

// openPhysicalDrives opens each physical drive once for IOCTL_DISK_PERFORMANCE polling;
// re-opening up to 8 device handles every sample was a measurable per-tick cost.
func openPhysicalDrives() {
	for idx := 0; idx < 8; idx++ {
		path, err := syscall.UTF16PtrFromString(fmt.Sprintf(`\\.\PhysicalDrive%d`, idx))
		if err != nil {
			continue
		}
		// Zero desired access is enough for IOCTL_DISK_PERFORMANCE (no admin needed).
		h, err := windows.CreateFile(path, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			continue
		}
		diskHandles = append(diskHandles, h)
	}
}

func queryAggregateDiskBytes() (readTotal, writeTotal uint64) {
	diskOnce.Do(openPhysicalDrives)
	for _, h := range diskHandles {
		var dp diskPerformance
		var bytesReturned uint32
		err := windows.DeviceIoControl(
			h,
			ioctlDiskPerformance,
			nil,
			0,
			(*byte)(unsafe.Pointer(&dp)),
			uint32(unsafe.Sizeof(dp)),
			&bytesReturned,
			nil,
		)
		if err == nil {
			if dp.BytesRead > 0 {
				readTotal += uint64(dp.BytesRead)
			}
			if dp.BytesWritten > 0 {
				writeTotal += uint64(dp.BytesWritten)
			}
		}
	}
	return readTotal, writeTotal
}

type mibIfRow struct {
	Name            [256]uint16
	Index           uint32
	Type            uint32
	Mtu             uint32
	Speed           uint32
	PhysAddrLen     uint32
	PhysAddr        [8]byte
	AdminStatus     uint32
	OperStatus      uint32
	LastChange      uint32
	InOctets        uint32
	InUcastPkts     uint32
	InNUcastPkts    uint32
	InDiscards      uint32
	InErrors        uint32
	InUnknownProtos uint32
	OutOctets       uint32
	OutUcastPkts    uint32
	OutNUcastPkts   uint32
	OutDiscards     uint32
	OutErrors       uint32
	OutQLen         uint32
	DescrLen        uint32
	Descr           [256]byte
}

func queryAggregateNetBytes() (rxTotal, txTotal uint64) {
	var size uint32
	procGetIfTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size == 0 {
		return 0, 0
	}
	buf := make([]byte, size)
	r1, _, _ := procGetIfTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r1 != 0 {
		return 0, 0
	}
	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	const ifTypeSoftwareLoopback = 24
	rowSize := unsafe.Sizeof(mibIfRow{})
	offset := unsafe.Sizeof(uint32(0))
	for i := uint32(0); i < numEntries; i++ {
		pos := offset + uintptr(i)*rowSize
		if pos+rowSize > uintptr(len(buf)) {
			break
		}
		row := (*mibIfRow)(unsafe.Pointer(&buf[pos]))
		if row.Type == ifTypeSoftwareLoopback {
			continue
		}
		rxTotal += uint64(row.InOctets)
		txTotal += uint64(row.OutOctets)
	}
	return rxTotal, txTotal
}

func getForegroundPID() uint32 {
	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return 0
	}
	var pid uint32
	procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	return pid
}

func filetimeToDurationNs(ft windows.Filetime) uint64 {
	ticks := (uint64(ft.HighDateTime) << 32) | uint64(ft.LowDateTime)
	return ticks * 100 // 100-nanosecond intervals
}

func mapWinPriority(prio uint32) hal.PriorityClass {
	switch prio {
	case windows.IDLE_PRIORITY_CLASS:
		return hal.PriorityIdle
	case windows.BELOW_NORMAL_PRIORITY_CLASS:
		return hal.PriorityBelowNormal
	case windows.ABOVE_NORMAL_PRIORITY_CLASS:
		return hal.PriorityAboveNormal
	case windows.HIGH_PRIORITY_CLASS:
		return hal.PriorityHigh
	case windows.REALTIME_PRIORITY_CLASS:
		return hal.PriorityRealtime
	default:
		return hal.PriorityNormal
	}
}

func deriveAppName(exeName, fullPath string) string {
	lowerExe := strings.ToLower(exeName)
	if lowerExe == "otop.exe" || lowerExe == "overtop.exe" {
		return "OverTop"
	}
	base := strings.TrimSuffix(exeName, filepath.Ext(exeName))
	if fullPath != "" {
		parent := filepath.Dir(fullPath)
		dir := filepath.Base(parent)
		// If immediate directory is a version folder like "v1.0" or "bin", step up one level.
		lowerDir := strings.ToLower(dir)
		if lowerDir == "bin" || (strings.HasPrefix(lowerDir, "v") && strings.Contains(lowerDir, ".")) {
			up := filepath.Base(filepath.Dir(parent))
			if up != "" && up != "." && up != `\` {
				dir = up
				lowerDir = strings.ToLower(dir)
			}
		}
		if lowerDir != "system32" && lowerDir != "syswow64" && lowerDir != "windows" && dir != "." && dir != `\` {
			return dir
		}
	}
	if base == "" {
		return exeName
	}
	return base
}

func isProtectedWindowsProcess(pid uint32, name string) bool {
	if pid <= 4 {
		return true
	}
	switch strings.ToLower(name) {
	case "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
		"services.exe", "lsass.exe", "winlogon.exe", "dwm.exe",
		"fontdrvhost.exe", "memory compression", "overtop.exe", "otop.exe":
		return true
	}
	return false
}

func clampPercent(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
