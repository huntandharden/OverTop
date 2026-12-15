package hal

import "context"

// Provider abstracts all OS-specific inspection, telemetry, and resource governing
// operations so Windows (Win32/NT) and macOS (libproc/Mach/IOKit/AppleSMC) share
// 100% identical upper layers without leaking unsafe calls.
type Provider interface {
	// Name returns the backend identifier ("windows-nt" or "darwin-mach").
	Name() string

	// SampleSystem collects system-wide CPU, per-core, memory, disk, network, GPU,
	// and active foreground process telemetry.
	SampleSystem(ctx context.Context) (*SystemSample, error)

	// ListProcesses enumerates all visible OS processes with raw CPU times, memory,
	// I/O counters, priority, and Efficiency/EcoQoS status.
	ListProcesses(ctx context.Context) ([]ProcessSnapshot, error)

	// InspectProcess performs deep Process Explorer-level inspection on a single PID
	// (threads, open handles/FDs, loaded modules, memory maps, privileges, wait chains).
	InspectProcess(ctx context.Context, pid uint32) (*ProcessInspection, error)

	// ListPorts returns active TCP/UDP listening ports and connections mapped to PIDs.
	ListPorts(ctx context.Context) ([]PortBinding, error)

	// ReadSensors queries thermal temperatures, fan speeds, power draw, and clocks.
	ReadSensors(ctx context.Context) ([]SensorReading, error)

	// HardwareInfo returns static CPU, SoC/Motherboard, RAM, Disk, and GPU details.
	HardwareInfo(ctx context.Context) (*HardwareInventory, error)

	// Startup Apps, OS Services, and Installed Desktop Applications:
	ListStartupItems(ctx context.Context) ([]StartupItem, error)
	SetStartupItemEnabled(id string, enabled bool) error
	ListServices(ctx context.Context) ([]ServiceItem, error)
	ControlService(name string, action string) error
	ListInstalledApps(ctx context.Context) ([]InstalledApp, error)

	// Process Explorer / Process Hacker (System Informer) Forensics & Advanced Controls:
	InspectProcessForensics(ctx context.Context, pid uint32) (*ProcessForensics, error)
	VerifyFileSignature(filePath string) SignatureInfo
	FindHandlesAndDLLs(ctx context.Context, query string) ([]HandleSearchMatch, error)
	CloseRemoteHandle(pid uint32, handleHex string) error
	ScanProcessStrings(ctx context.Context, pid uint32, minLen int, filter string, limit int) ([]MemoryStringMatch, error)
	ReadProcessMemoryHex(pid uint32, addressHex string, length int) (*MemoryHexDump, error)
	SuspendThread(tid uint32) error
	ResumeThread(tid uint32) error
	SetProcessPrivilege(pid uint32, privilegeName string, enabled bool) error

	// Users, Scheduled Tasks, Power Assertions & Network Maintenance:
	ListUserSessions(ctx context.Context) ([]UserSession, error)
	ListScheduledTasks(ctx context.Context) ([]ScheduledTask, error)
	FlushDNSCache() error
	SetKeepAwake(enabled bool) error

	// Process Control & Resource Governor primitives:
	KillProcess(pid uint32, tree bool) error
	SuspendProcess(pid uint32) error
	ResumeProcess(pid uint32) error
	SetPriority(pid uint32, class PriorityClass) error
	SetEcoMode(pid uint32, enabled bool) error
	SetAffinity(pid uint32, coreMask uint64) error
	SetCPUCap(pid uint32, maxPercent float64) error
	ClearCPUCap(pid uint32) error
	TrimWorkingSet(pid uint32) error

	// Close releases any held OS handles (such as Job Objects or SMC connections).
	Close() error
}
