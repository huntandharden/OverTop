package portable

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// ExecutionMode describes whether OverTop is running self-contained (portable)
// or connected to a system-installed background daemon/service.
type ExecutionMode string

const (
	ModePortable  ExecutionMode = "portable"
	ModeInstalled ExecutionMode = "installed"
)

// Environment holds resolved runtime paths, mode, and privilege status.
type Environment struct {
	Mode          ExecutionMode `json:"mode"`
	ExecutableDir string        `json:"executable_dir"`
	DataDir       string        `json:"data_dir"`
	ConfigPath    string        `json:"config_path"`
	DatabasePath  string        `json:"database_path"`
	SocketOrPipe  string        `json:"socket_or_pipe"`
	IsElevated    bool          `json:"is_elevated"`
}

// Config represents OverTop's TOML configuration (portable or system-wide).
type Config struct {
	General  GeneralConfig  `toml:"general" json:"general"`
	Sampling SamplingConfig `toml:"sampling" json:"sampling"`
	Governor GovernorConfig `toml:"governor" json:"governor"`
	Rescue   RescueConfig   `toml:"rescue_core" json:"rescue_core"`
	Memory   MemoryConfig   `toml:"memory_guard" json:"memory_guard"`
	AI       AIConfig       `toml:"ai" json:"ai"`
}

type GeneralConfig struct {
	Language string `toml:"language" json:"language"` // tr, en, de, fr, es
	Theme    string `toml:"theme" json:"theme"`       // dark, light, system
}

type SamplingConfig struct {
	IntervalMs       int `toml:"interval_ms" json:"interval_ms"`
	HistoryRetention int `toml:"history_retention_hours" json:"history_retention_hours"`
	RingBufferPoints int `toml:"ring_buffer_points" json:"ring_buffer_points"`
}

type GovernorConfig struct {
	Enabled           bool              `toml:"enabled" json:"enabled"`
	DryRun            bool              `toml:"dry_run" json:"dry_run"`
	ProtectForeground bool              `toml:"protect_foreground" json:"protect_foreground"`
	HighCPUPercent    float64           `toml:"high_cpu_percent" json:"high_cpu_percent"`
	SustainedSeconds  int               `toml:"sustained_seconds" json:"sustained_seconds"`
	ExemptApps        []string          `toml:"exempt_apps" json:"exempt_apps"`
	BlockedProcesses  []string          `toml:"blocked_processes" json:"blocked_processes"`
	Ladder            []EscalationStage `toml:"ladder" json:"ladder"`
	AppBudgets        []AppBudgetRule   `toml:"app_budgets" json:"app_budgets"`
}

type EscalationStage struct {
	Action         string  `toml:"action" json:"action"` // priority, eco_qos, cpu_cap, cpu_cap_relative, suspend
	Priority       string  `toml:"priority,omitempty" json:"priority,omitempty"`
	CPUCapPercent  float64 `toml:"cpu_cap_percent,omitempty" json:"cpu_cap_percent,omitempty"`
	CPUCapRelative float64 `toml:"cpu_cap_relative,omitempty" json:"cpu_cap_relative,omitempty"`
}

type AppBudgetRule struct {
	AppMatch       string  `toml:"app" json:"app"`
	MaxCPUPercent  float64 `toml:"max_cpu_percent,omitempty" json:"max_cpu_percent,omitempty"`
	MaxMemoryMB    uint64  `toml:"max_memory_mb,omitempty" json:"max_memory_mb,omitempty"`
	EnforceEcoMode bool    `toml:"enforce_eco_mode,omitempty" json:"enforce_eco_mode,omitempty"`
}

type RescueConfig struct {
	Enabled             bool     `toml:"enabled" json:"enabled"`
	TriggerCPUPercent   float64  `toml:"trigger_cpu_percent" json:"trigger_cpu_percent"`
	ReleaseBelowPercent float64  `toml:"release_below_percent" json:"release_below_percent"`
	HoldSeconds         int      `toml:"hold_seconds" json:"hold_seconds"`
	ReservedCores       int      `toml:"reserved_cores" json:"reserved_cores"`
	ShieldedProcesses   []string `toml:"shielded_processes" json:"shielded_processes"`
}

type MemoryConfig struct {
	Enabled               bool    `toml:"enabled" json:"enabled"`
	TriggerUsedPercent    float64 `toml:"trigger_used_percent" json:"trigger_used_percent"`
	AutoTrimBackgroundSet bool    `toml:"auto_trim_background" json:"auto_trim_background"`
}

type AIConfig struct {
	Provider      string `toml:"provider" json:"provider"` // ollama, openai, anthropic, gemini
	Endpoint      string `toml:"endpoint" json:"endpoint"`
	Model         string `toml:"model" json:"model"`
	MaskSensitive bool   `toml:"mask_sensitive" json:"mask_sensitive"`
}

// DefaultConfig returns safe out-of-the-box defaults with a safe dry-run-first policy model.
func DefaultConfig() Config {
	shielded := []string{"dwm.exe", "explorer.exe", "csrss.exe", "overtop.exe", "otop.exe"}
	if runtime.GOOS == "linux" {
		shielded = []string{"systemd", "init", "overtop", "otop"}
	}
	if runtime.GOOS == "darwin" {
		shielded = []string{"WindowServer", "Finder", "Dock", "overtop", "otop"}
	}
	return Config{
		General: GeneralConfig{
			Language: "tr",
			Theme:    "dark",
		},
		Sampling: SamplingConfig{
			IntervalMs:       1000,
			HistoryRetention: 72,
			RingBufferPoints: 300,
		},
		Governor: GovernorConfig{
			Enabled:           true,
			DryRun:            true, // Always start in safe dry-run mode
			ProtectForeground: true,
			HighCPUPercent:    85.0,
			SustainedSeconds:  8,
			ExemptApps:        []string{},
			BlockedProcesses:  []string{},
			Ladder: []EscalationStage{
				{Action: "priority", Priority: "below_normal"},
				{Action: "eco_qos"},
				{Action: "cpu_cap_relative", CPUCapRelative: 0.50},
				{Action: "cpu_cap_relative", CPUCapRelative: 0.25},
			},
			AppBudgets: []AppBudgetRule{},
		},
		Rescue: RescueConfig{
			Enabled:             true,
			TriggerCPUPercent:   92.0,
			ReleaseBelowPercent: 75.0,
			HoldSeconds:         10,
			ReservedCores:       1,
			ShieldedProcesses:   shielded,
		},
		Memory: MemoryConfig{
			Enabled:               true,
			TriggerUsedPercent:    88.0,
			AutoTrimBackgroundSet: true,
		},
		AI: AIConfig{
			Provider:      "ollama",
			Endpoint:      "http://127.0.0.1:11434",
			Model:         "llama3.2",
			MaskSensitive: true,
		},
	}
}

// Resolve detects portable vs installed mode without polluting system directories
// when running portably. Portable mode is the default unless installed into the
// OS system program folder AND no portable marker exists next to the executable.
func Resolve(forcePortable bool, customDataDir string) (*Environment, error) {
	exePath, err := os.Executable()
	if err != nil {
		exePath = "."
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	exeDir := filepath.Dir(exePath)

	// On macOS, if running inside OverTop.app/Contents/MacOS/overtop, place portable
	// data next to OverTop.app so the bundle remains clean and self-contained.
	portableBaseDir := exeDir
	if runtime.GOOS == "darwin" {
		cleanDir := filepath.ToSlash(exeDir)
		if idx := strings.Index(cleanDir, ".app/Contents/MacOS"); idx != -1 {
			bundlePath := cleanDir[:idx+4]
			portableBaseDir = filepath.Dir(filepath.FromSlash(bundlePath))
		}
	}

	mode := ModePortable
	if !forcePortable && customDataDir == "" && isSystemInstallLocation(exeDir) && !hasPortableMarker(portableBaseDir) {
		mode = ModeInstalled
	}

	var dataDir string
	switch {
	case customDataDir != "":
		dataDir = customDataDir
	case mode == ModeInstalled:
		dataDir = systemDataDir()
	default:
		dataDir = filepath.Join(portableBaseDir, "data")
		if err := ensureWritableDir(dataDir); err != nil {
			// Fallback if launched from read-only media (e.g., mounted DMG / CD-ROM)
			fallback := filepath.Join(os.TempDir(), "overtop-portable-data")
			if mkErr := os.MkdirAll(fallback, 0o755); mkErr == nil {
				dataDir = fallback
			}
		}
	}

	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("create data directory %s: %w", dataDir, err)
	}

	if mode == ModeInstalled && customDataDir == "" {
		// A non-elevated client cannot change the ACL and must not fail because of it.
		if err := hardenSystemDataDir(dataDir); err != nil && checkElevated() {
			return nil, fmt.Errorf("secure data directory: %w", err)
		}
	}

	return &Environment{
		Mode:          mode,
		ExecutableDir: exeDir,
		DataDir:       dataDir,
		ConfigPath:    filepath.Join(dataDir, "config.toml"),
		DatabasePath:  filepath.Join(dataDir, "history.db"),
		SocketOrPipe:  defaultIPCAddress(mode, dataDir),
		IsElevated:    checkElevated(),
	}, nil
}

// LoadOrInitConfig loads config.toml from env.ConfigPath, writing DefaultConfig()
// on first launch so portable users immediately get a documented config file.
func LoadOrInitConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, SaveConfig(path, cfg)
		}
		return cfg, err
	}
	if err := toml.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	return cfg, nil
}

// SaveConfig writes cfg atomically to path in TOML format.
func SaveConfig(path string, cfg Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	encoded, err := toml.Marshal(cfg)
	if err != nil {
		return err
	}
	header := []byte("# OverTop (otop) Configuration File\n# Portable-first cross-platform task manager & resource governor\n\n")
	tmp, err := os.CreateTemp(filepath.Dir(path), ".overtop-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(header, encoded...))
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}

func hasPortableMarker(baseDir string) bool {
	markers := []string{
		filepath.Join(baseDir, "portable.toml"),
		filepath.Join(baseDir, ".portable"),
		filepath.Join(baseDir, "data", "config.toml"),
	}
	for _, m := range markers {
		if _, err := os.Stat(m); err == nil {
			return true
		}
	}
	return false
}

func ensureWritableDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	probe := filepath.Join(dir, ".write_probe")
	if err := os.WriteFile(probe, []byte("ok"), 0o600); err != nil {
		return err
	}
	_ = os.Remove(probe)
	return nil
}

func isSystemInstallLocation(exeDir string) bool {
	lower := strings.ToLower(filepath.ToSlash(exeDir))
	if runtime.GOOS == "windows" {
		pf := strings.ToLower(filepath.ToSlash(os.Getenv("ProgramFiles")))
		pfx86 := strings.ToLower(filepath.ToSlash(os.Getenv("ProgramFiles(x86)")))
		if pf != "" && strings.HasPrefix(lower, pf+"/") {
			return true
		}
		if pfx86 != "" && strings.HasPrefix(lower, pfx86+"/") {
			return true
		}
		return false
	}
	if runtime.GOOS == "darwin" {
		// Only treat /Applications/OverTop.app as installed if the LaunchDaemon exists.
		if strings.HasPrefix(lower, "/applications/") || strings.HasPrefix(lower, "/usr/local/bin") {
			if _, err := os.Stat("/Library/LaunchDaemons/com.overtop.daemon.plist"); err == nil {
				return true
			}
		}
	}
	return false
}

func systemDataDir() string {
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "OverTop")
	}
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/OverTop"
	}
	return "/var/lib/overtop"
}

func defaultIPCAddress(mode ExecutionMode, dataDir string) string {
	if runtime.GOOS == "windows" {
		if mode == ModeInstalled {
			return `\\.\pipe\overtop-daemon`
		}
		return `\\.\pipe\overtop-portable`
	}
	if mode == ModeInstalled {
		return "/var/run/overtop.sock"
	}
	return filepath.Join(dataDir, "overtop.sock")
}
