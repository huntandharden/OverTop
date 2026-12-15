package hal

import (
	"context"
	"time"

	"github.com/huntandharden/OverTop/internal/gpuproc"
)

// PriorityClass normalizes process scheduling priority across Windows and macOS.
type PriorityClass string

const (
	PriorityIdle        PriorityClass = "idle"
	PriorityBelowNormal PriorityClass = "below_normal"
	PriorityNormal      PriorityClass = "normal"
	PriorityAboveNormal PriorityClass = "above_normal"
	PriorityHigh        PriorityClass = "high"
	PriorityRealtime    PriorityClass = "realtime"
)

// SystemSample captures a point-in-time system telemetry snapshot.
type SystemSample struct {
	Timestamp       time.Time    `json:"timestamp"`
	OS              string       `json:"os"`
	Arch            string       `json:"arch"`
	Hostname        string       `json:"hostname"`
	UptimeSeconds   uint64       `json:"uptime_seconds"`
	CPUTotalPercent float64      `json:"cpu_total_percent"`
	Cores           []CoreSample `json:"cores"`
	Memory          MemoryStats  `json:"memory"`
	Disk            DiskIOStats  `json:"disk"`
	Network         NetIOStats   `json:"network"`
	GPUs            []GPUStats   `json:"gpus"`
	ForegroundPID   uint32       `json:"foreground_pid"`
}

// CoreSample holds per-logical-core usage and hardware topology hints (P-core vs E-core).
type CoreSample struct {
	Index          int     `json:"index"`
	UsagePercent   float64 `json:"usage_percent"`
	UserPercent    float64 `json:"user_percent"`
	KernelPercent  float64 `json:"kernel_percent"`
	FrequencyMHz   uint32  `json:"frequency_mhz,omitempty"`
	IsEfficiency   bool    `json:"is_efficiency"` // Intel hybrid / Apple Silicon E-Core
	IsRescueShield bool    `json:"is_rescue_shield"`
}

// MemoryStats holds physical RAM, swap/pagefile, and OS memory pressure indicators.
type MemoryStats struct {
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	CachedBytes    uint64  `json:"cached_bytes"`
	UsedPercent    float64 `json:"used_percent"`
	SwapTotalBytes uint64  `json:"swap_total_bytes"`
	SwapUsedBytes  uint64  `json:"swap_used_bytes"`
	PressureLevel  string  `json:"pressure_level"` // normal, warn, critical
}

// DiskIOStats summarizes aggregate disk throughput across physical/mounted volumes.
type DiskIOStats struct {
	ReadBytesTotal   uint64  `json:"read_bytes_total"`
	WriteBytesTotal  uint64  `json:"write_bytes_total"`
	ReadBytesPerSec  float64 `json:"read_bytes_per_sec"`
	WriteBytesPerSec float64 `json:"write_bytes_per_sec"`
}

// NetIOStats summarizes aggregate network throughput across non-loopback interfaces.
type NetIOStats struct {
	RxBytesTotal  uint64  `json:"rx_bytes_total"`
	TxBytesTotal  uint64  `json:"tx_bytes_total"`
	RxBytesPerSec float64 `json:"rx_bytes_per_sec"`
	TxBytesPerSec float64 `json:"tx_bytes_per_sec"`
}

// GPUStats reports per-adapter GPU utilization, dedicated/shared VRAM, and temperature.
type GPUStats struct {
	Index           int     `json:"index"`
	Name            string  `json:"name"`
	Vendor          string  `json:"vendor"`
	Usage3DPercent  float64 `json:"usage_3d_percent"`
	VRAMTotalBytes  uint64  `json:"vram_total_bytes"`
	VRAMUsedBytes   uint64  `json:"vram_used_bytes"`
	SharedUsedBytes uint64  `json:"shared_used_bytes"`
	TemperatureC    float64 `json:"temperature_c,omitempty"`
	PowerWatts      float64 `json:"power_watts,omitempty"`
}

// ProcessSnapshot represents raw and computed telemetry for a single OS process.
type ProcessSnapshot struct {
	PID             uint32        `json:"pid"`
	PPID            uint32        `json:"ppid"`
	Name            string        `json:"name"`
	AppName         string        `json:"app_name"`
	ExePath         string        `json:"exe_path"`
	CommandLine     string        `json:"command_line"`
	Username        string        `json:"username"`
	Status          string        `json:"status"` // running, sleeping, suspended, zombie
	StartTime       time.Time     `json:"start_time"`
	CPUPercent      float64       `json:"cpu_percent"`
	CPUTimeUserNs   uint64        `json:"cpu_time_user_ns"`
	CPUTimeKernelNs uint64        `json:"cpu_time_kernel_ns"`
	WorkingSetBytes uint64        `json:"working_set_bytes"`
	PrivateBytes    uint64        `json:"private_bytes"`
	VirtualBytes    uint64        `json:"virtual_bytes"`
	IOReadBytes     uint64        `json:"io_read_bytes"`
	IOWriteBytes    uint64        `json:"io_write_bytes"`
	IOReadPerSec    float64       `json:"io_read_per_sec"`
	IOWritePerSec   float64       `json:"io_write_per_sec"`
	ThreadCount     uint32        `json:"thread_count"`
	HandleCount     uint32        `json:"handle_count"`
	Priority        PriorityClass `json:"priority"`
	IsEcoMode       bool          `json:"is_eco_mode"`
	IsForeground    bool          `json:"is_foreground"`
	IsProtected     bool          `json:"is_protected"`
	AffinityMask    uint64        `json:"affinity_mask,omitempty"`
}

// ProcessInspection provides deep Process Explorer-grade diagnostics for a single PID.
type ProcessInspection struct {
	PID           uint32          `json:"pid"`
	Name          string          `json:"name"`
	ExePath       string          `json:"exe_path"`
	InspectNote   string          `json:"inspect_note,omitempty"` // E.g. elevation / SIP notice
	Threads       []ThreadDetail  `json:"threads"`
	Handles       []HandleDetail  `json:"handles"`
	Modules       []ModuleDetail  `json:"modules"`
	MemoryRegions []MemoryRegion  `json:"memory_regions"`
	Privileges    []SecurityClaim `json:"privileges"`
	WaitChains    []WaitChainNode `json:"wait_chains"`
}

type ThreadDetail struct {
	TID          uint32 `json:"tid"`
	Name         string `json:"name,omitempty"`
	State        string `json:"state"`
	WaitReason   string `json:"wait_reason,omitempty"`
	Priority     int32  `json:"priority"`
	CPUTimeMs    uint64 `json:"cpu_time_ms"`
	StartAddress string `json:"start_address,omitempty"`
}

type HandleDetail struct {
	HandleOrFD string `json:"handle_or_fd"`
	Kind       string `json:"kind"` // File, Socket, Mutant, Section, Pipe, Vnode, Kqueue...
	Target     string `json:"target"`
	Access     string `json:"access,omitempty"`
}

type ModuleDetail struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	BaseAddress string `json:"base_address"`
	SizeBytes   uint64 `json:"size_bytes"`
}

type MemoryRegion struct {
	BaseAddress string `json:"base_address"`
	SizeBytes   uint64 `json:"size_bytes"`
	Protection  string `json:"protection"` // r--, rw-, r-x, rwx
	State       string `json:"state"`      // Commit, Reserve, Free / Mapped, Private, Shared
	MappedFile  string `json:"mapped_file,omitempty"`
}

type SecurityClaim struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"` // Windows Token Privilege / macOS Sandbox or Entitlement
}

type WaitChainNode struct {
	TID          uint32 `json:"tid"`
	IsDeadlocked bool   `json:"is_deadlocked"`
	Summary      string `json:"summary"`
	BlockedOnPID uint32 `json:"blocked_on_pid,omitempty"`
	BlockedOnTID uint32 `json:"blocked_on_tid,omitempty"`
	ResourceKind string `json:"resource_kind,omitempty"`
}

// PortBinding links an active TCP/UDP listening port or connection to an owning process.
type PortBinding struct {
	Protocol   string `json:"protocol"` // tcp, tcp6, udp, udp6
	LocalIP    string `json:"local_ip"`
	LocalPort  uint16 `json:"local_port"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	RemotePort uint16 `json:"remote_port,omitempty"`
	State      string `json:"state"` // LISTEN, ESTABLISHED, TIME_WAIT...
	PID        uint32 `json:"pid"`
	Process    string `json:"process"`
}

// SensorReading represents a thermal, fan, voltage, or power sensor value.
type SensorReading struct {
	ID       string  `json:"id"`
	Category string  `json:"category"` // temperature, fan, power, battery, clock
	Name     string  `json:"name"`
	Value    float64 `json:"value"`
	Unit     string  `json:"unit"` // C, RPM, W, %, MHz
}

// HardwareInventory holds static hardware specifications for the Hardware & Devices view.
type HardwareInventory struct {
	CPUModel         string       `json:"cpu_model"`
	CPUVendor        string       `json:"cpu_vendor"`
	PhysicalCores    int          `json:"physical_cores"`
	LogicalCores     int          `json:"logical_cores"`
	PerformanceCores int          `json:"performance_cores,omitempty"`
	EfficiencyCores  int          `json:"efficiency_cores,omitempty"`
	BoardOrSoC       string       `json:"board_or_soc"`
	TotalRAMBytes    uint64       `json:"total_ram_bytes"`
	Disks            []DiskDevice `json:"disks"`
	GPUs             []GPUStats   `json:"gpus"`
}

type DiskDevice struct {
	Name         string `json:"name"`
	Model        string `json:"model"`
	MountOrDrive string `json:"mount_or_drive"`
	Filesystem   string `json:"filesystem"`
	TotalBytes   uint64 `json:"total_bytes"`
	FreeBytes    uint64 `json:"free_bytes"`
	HealthStatus string `json:"health_status"`
}

// StartupItem represents an OS login/boot startup entry (Windows Registry/Startup or macOS LaunchAgent).
type StartupItem struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Command  string `json:"command"`
	Location string `json:"location"`
	Scope    string `json:"scope"` // user, system
	Enabled  bool   `json:"enabled"`
}

// ServiceItem represents a Windows SCM service or macOS launchd service.
type ServiceItem struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	State       string `json:"state"`      // running, stopped, paused
	StartType   string `json:"start_type"` // auto, manual, disabled
	PID         uint32 `json:"pid,omitempty"`
	BinaryPath  string `json:"binary_path,omitempty"`
}

// InstalledApp represents a registered desktop application.
type InstalledApp struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Version         string `json:"version"`
	Publisher       string `json:"publisher,omitempty"`
	InstallLocation string `json:"install_location,omitempty"`
	UninstallCmd    string `json:"uninstall_cmd,omitempty"`
	SizeBytes       uint64 `json:"size_bytes,omitempty"`
}

// ProcessGPUProvider is implemented by providers that can report per-process GPU
// usage. It is optional and queried only on demand (never on the sampling tick).
type ProcessGPUProvider interface {
	// ProcessGPU returns GPU usage per process. The first call after a pause
	// blocks about one second to obtain a utilization delta.
	ProcessGPU(ctx context.Context) ([]gpuproc.Proc, error)
}
