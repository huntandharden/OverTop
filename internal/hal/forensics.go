package hal

import "time"

// SignatureInfo holds Authenticode (Windows) or CodeSign (macOS) binary verification status.
type SignatureInfo struct {
	Status    string `json:"status"` // verified, unsigned, untrusted, unknown
	Subject   string `json:"subject,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
}

// EnvEntry represents a single environment variable read from a target process's PEB/procargs.
type EnvEntry struct {
	Key      string `json:"key"`
	Value    string `json:"value"`
	IsSecret bool   `json:"is_secret"`
}

// TokenSecurityInfo provides Process Hacker / System Informer-grade process security details.
type TokenSecurityInfo struct {
	User           string          `json:"user"`
	SIDOrUID       string          `json:"sid_or_uid"`
	SessionID      uint32          `json:"session_id"`
	IntegrityLevel string          `json:"integrity_level"` // Untrusted, Low, Medium, High, System, Root
	IsElevated     bool            `json:"is_elevated"`
	Mitigations    []string        `json:"mitigations"` // DEP, ASLR, HighEntropyASLR, CFG, DynamicCodeBlocked...
	Privileges     []SecurityClaim `json:"privileges"`
}

// ProcessForensics extends ProcessInspection with PEB command line/CWD/environment,
// SHA-256 hash, digital signature, exploit mitigations, and RWX memory anomaly counts.
type ProcessForensics struct {
	PID            uint32             `json:"pid"`
	PPID           uint32             `json:"ppid"`
	Name           string             `json:"name"`
	ExePath        string             `json:"exe_path"`
	CommandLine    string             `json:"command_line"`
	CurrentDir     string             `json:"current_dir"`
	Architecture   string             `json:"architecture"`
	Subsystem      string             `json:"subsystem,omitempty"`
	FileSizeBytes  uint64             `json:"file_size_bytes"`
	SHA256         string             `json:"sha256,omitempty"`
	StartTime      time.Time          `json:"start_time"`
	Signature      SignatureInfo      `json:"signature"`
	Token          TokenSecurityInfo  `json:"token"`
	Environment    []EnvEntry         `json:"environment"`
	RWXRegionCount int                `json:"rwx_region_count"`
	Inspection     *ProcessInspection `json:"inspection"`
}

// HandleSearchMatch represents a result for Global "Find Handle or DLL" (Ctrl+F).
type HandleSearchMatch struct {
	PID         uint32 `json:"pid"`
	ProcessName string `json:"process_name"`
	MatchKind   string `json:"match_kind"` // Handle, File, Socket, DLL/Module
	HandleOrRef string `json:"handle_or_ref"`
	TargetPath  string `json:"target_path"`
	CanClose    bool   `json:"can_close"`
}

// MemoryStringMatch represents an ASCII or UTF-16 string extracted from live process memory.
type MemoryStringMatch struct {
	Address  string `json:"address"`
	Encoding string `json:"encoding"` // ascii, utf16le
	Value    string `json:"value"`
}

// MemoryHexDump holds a formatted hex & ASCII slice read from a virtual memory address.
type MemoryHexDump struct {
	BaseAddress string   `json:"base_address"`
	SizeBytes   int      `json:"size_bytes"`
	Lines       []string `json:"lines"`
}

// UserSession models an interactive or remote OS login session (Users view).
type UserSession struct {
	SessionID    uint32  `json:"session_id"`
	Username     string  `json:"username"`
	Domain       string  `json:"domain,omitempty"`
	State        string  `json:"state"` // active, connected, disconnected
	ClientName   string  `json:"client_name,omitempty"`
	ProcessCount int     `json:"process_count"`
	CPUPercent   float64 `json:"cpu_percent"`
	MemoryBytes  uint64  `json:"memory_bytes"`
}

// ScheduledTask models a Windows Task Scheduler job or macOS launchd calendar/interval job.
type ScheduledTask struct {
	Path    string `json:"path"`
	Name    string `json:"name"`
	Author  string `json:"author,omitempty"`
	Command string `json:"command"`
	Trigger string `json:"trigger,omitempty"`
	Enabled bool   `json:"enabled"`
}
