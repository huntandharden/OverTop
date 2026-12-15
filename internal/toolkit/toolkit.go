package toolkit

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/huntandharden/OverTop/internal/hal"
)

// RiskFinding represents a security heuristic alert.
type RiskFinding struct {
	Severity        string `json:"severity"` // high, medium, low
	Category        string `json:"category"` // masquerading, temp_execution, rwx_injection, unsigned_binary
	PID             uint32 `json:"pid"`
	ProcessName     string `json:"process_name"`
	ExePath         string `json:"exe_path"`
	SignatureStatus string `json:"signature_status"`
	Description     string `json:"description"`
	Recommendation  string `json:"recommendation"`
}

// RAMCleanReport summarizes a bulk working-set optimization pass.
type RAMCleanReport struct {
	TrimmedProcesses int    `json:"trimmed_processes"`
	BeforeUsedBytes  uint64 `json:"before_used_bytes"`
	AfterUsedBytes   uint64 `json:"after_used_bytes"`
	ReclaimedBytes   uint64 `json:"reclaimed_bytes"`
}

// DiskCleanupTarget describes a safe temporary/cache location eligible for cleanup.
type DiskCleanupTarget struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Path       string `json:"path"`
	FileCount  int    `json:"file_count"`
	TotalBytes uint64 `json:"total_bytes"`
}

// NetAdapterInfo summarizes a local network interface for the Toolkit Repair & Network workspace.
type NetAdapterInfo struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac"`
	MTU       int      `json:"mtu"`
	IsUp      bool     `json:"is_up"`
	Addresses []string `json:"addresses"`
}

var canonicalWindowsSystemBins = map[string]string{
	"svchost.exe":  `\windows\system32\svchost.exe`,
	"lsass.exe":    `\windows\system32\lsass.exe`,
	"csrss.exe":    `\windows\system32\csrss.exe`,
	"services.exe": `\windows\system32\services.exe`,
	"smss.exe":     `\windows\system32\smss.exe`,
	"wininit.exe":  `\windows\system32\wininit.exe`,
	"winlogon.exe": `\windows\system32\winlogon.exe`,
	"dwm.exe":      `\windows\system32\dwm.exe`,
	"explorer.exe": `\windows\explorer.exe`,
}

// ScanSecurityRisks runs contextual masquerading, temp-execution, Authenticode/CodeSign,
// and unbacked RWX memory injection checks across active processes.
func ScanSecurityRisks(ctx context.Context, prov hal.Provider) ([]RiskFinding, error) {
	procs, err := prov.ListProcesses(ctx)
	if err != nil {
		return nil, err
	}

	selfExe, _ := os.Executable()
	selfExeLower := strings.ToLower(selfExe)

	var findings []RiskFinding
	inspectedRWX := 0

	for _, p := range procs {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}
		if p.PID <= 4 || p.ExePath == "" {
			continue
		}
		pathLower := strings.ToLower(p.ExePath)
		if selfExeLower != "" && pathLower == selfExeLower {
			continue
		}
		nameLower := strings.ToLower(p.Name)

		// 0. Fileless / deleted-binary execution: the image was removed from disk after launch, or
		// never lived on disk (memfd). Common for droppers that erase themselves; also seen
		// briefly during legitimate package upgrades, so the text says so.
		if strings.HasSuffix(p.ExePath, " (deleted)") || strings.HasPrefix(p.ExePath, "/memfd:") {
			findings = append(findings, RiskFinding{
				Severity:        "high",
				Category:        "fileless_execution",
				PID:             p.PID,
				ProcessName:     p.Name,
				ExePath:         p.ExePath,
				SignatureStatus: "unknown",
				Description:     "Çalışan sürecin yürütülebilir dosyası diskten silinmiş veya hiç diskte olmamış (memfd). Paket güncellemesi sırasında meşru olarak da görülebilir.",
				Recommendation:  "Güncelleme yapılmadıysa süreci askıya alıp /proc/<pid>/exe üzerinden kopyasını delil olarak saklayın, bağlantılarını ve komut satırını inceleyin.",
			})
			continue
		}

		// 1. System Process Masquerading Check
		if runtime.GOOS == "windows" {
			if expectedSuffix, isSysName := canonicalWindowsSystemBins[nameLower]; isSysName {
				if !strings.HasSuffix(pathLower, expectedSuffix) {
					sig := prov.VerifyFileSignature(p.ExePath)
					findings = append(findings, RiskFinding{
						Severity:        "high",
						Category:        "masquerading",
						PID:             p.PID,
						ProcessName:     p.Name,
						ExePath:         p.ExePath,
						SignatureStatus: sig.Status,
						Description:     fmt.Sprintf("Kritik sistem süreci adı (%s) beklenen dizin (%s) dışından çalışıyor!", p.Name, expectedSuffix),
						Recommendation:  "Süreci hemen askıya alın (Suspend), SHA-256 ve dijital imzasını doğrulayın veya Kill List'e ekleyip karantinaya alın.",
					})
				}
			}
		}

		// 2. High-Risk Temporary / Downloads Execution Path Check
		inRiskyDir := strings.Contains(pathLower, `\appdata\local\temp\`) ||
			strings.Contains(pathLower, `\windows\temp\`) ||
			strings.Contains(pathLower, `\downloads\`) ||
			strings.Contains(pathLower, `\users\public\`) ||
			strings.HasPrefix(pathLower, "/tmp/") ||
			strings.HasPrefix(pathLower, "/var/tmp/")

		if inRiskyDir {
			sig := prov.VerifyFileSignature(p.ExePath)
			sev := "medium"
			if sig.Status != "verified" {
				sev = "high"
			}
			findings = append(findings, RiskFinding{
				Severity:        sev,
				Category:        "temp_execution",
				PID:             p.PID,
				ProcessName:     p.Name,
				ExePath:         p.ExePath,
				SignatureStatus: sig.Status,
				Description:     fmt.Sprintf("Geçici veya yüksek riskli dizinden çalışan süreç (İmza durumu: %s)", sig.Status),
				Recommendation:  "Geçici kurulum aracı değilse bağlantıları ve bellek dizgilerini (Memory Strings) inceleyin.",
			})
		}

		// 3. Unbacked Private RWX Memory Region Check (bounded to first 45 accessible user processes for speed)
		if !p.IsProtected && inspectedRWX < 45 {
			inspectedRWX++
			ins, err := prov.InspectProcess(ctx, p.PID)
			if err == nil && ins != nil {
				rwxPrivate := 0
				for _, mr := range ins.MemoryRegions {
					if mr.Protection == "rwx" && strings.Contains(mr.State, "Private") && mr.MappedFile == "" {
						rwxPrivate++
					}
				}
				// Note: JIT engines (browsers, Node, .NET, Java) legitimately allocate RWX pages;
				// flag non-JIT processes or surface informational/medium notice clearly.
				isKnownJIT := strings.Contains(nameLower, "chrome") || strings.Contains(nameLower, "msedge") ||
					strings.Contains(nameLower, "brave") || strings.Contains(nameLower, "firefox") ||
					strings.Contains(nameLower, "code") || strings.Contains(nameLower, "node") ||
					strings.Contains(nameLower, "java") || strings.Contains(nameLower, "powershell") ||
					strings.Contains(nameLower, "antigravity")

				if rwxPrivate > 0 && !isKnownJIT {
					sig := prov.VerifyFileSignature(p.ExePath)
					findings = append(findings, RiskFinding{
						Severity:        "medium",
						Category:        "rwx_injection",
						PID:             p.PID,
						ProcessName:     p.Name,
						ExePath:         p.ExePath,
						SignatureStatus: sig.Status,
						Description:     fmt.Sprintf("Dosya karşılığı olmayan %d adet özel RWX (Read-Write-Execute) bellek bölgesi tespit edildi.", rwxPrivate),
						Recommendation:  "JIT derleyici kullanmayan uygulamalarda özel RWX bölgeleri bellek enjeksiyonu işareti olabilir; Hex/Strings sekmesinden inceleyin.",
					})
				}
			}
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity == "high"
		}
		return findings[i].PID < findings[j].PID
	})
	return findings, nil
}

// CleanSystemRAM trims working sets across non-protected processes and measures reclaimed physical RAM.
func CleanSystemRAM(ctx context.Context, prov hal.Provider) (*RAMCleanReport, error) {
	beforeSys, err := prov.SampleSystem(ctx)
	if err != nil {
		return nil, err
	}
	procs, err := prov.ListProcesses(ctx)
	if err != nil {
		return nil, err
	}

	trimmed := 0
	for _, p := range procs {
		if p.IsProtected || p.PID <= 4 || p.IsForeground || p.WorkingSetBytes < 16*1024*1024 {
			continue
		}
		if prov.TrimWorkingSet(p.PID) == nil {
			trimmed++
		}
	}

	time.Sleep(180 * time.Millisecond)
	afterSys, err := prov.SampleSystem(ctx)
	if err != nil {
		afterSys = beforeSys
	}

	var reclaimed uint64
	if beforeSys.Memory.UsedBytes > afterSys.Memory.UsedBytes {
		reclaimed = beforeSys.Memory.UsedBytes - afterSys.Memory.UsedBytes
	}
	return &RAMCleanReport{
		TrimmedProcesses: trimmed,
		BeforeUsedBytes:  beforeSys.Memory.UsedBytes,
		AfterUsedBytes:   afterSys.Memory.UsedBytes,
		ReclaimedBytes:   reclaimed,
	}, nil
}

// ScanDiskCleanup enumerates safe stale temporary files (>6 hours old) across OS temp/crash directories.
func ScanDiskCleanup() []DiskCleanupTarget {
	type candidate struct {
		id   string
		name string
		path string
	}
	var cands []candidate
	if runtime.GOOS == "windows" {
		if userTmp := os.TempDir(); userTmp != "" {
			cands = append(cands, candidate{"user_temp", "Kullanıcı Geçici Dosyaları (%TEMP%)", userTmp})
		}
		if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
			cands = append(cands, candidate{"crash_dumps", "Uygulama Çökme Dökümleri (CrashDumps)", filepath.Join(localApp, "CrashDumps")})
		}
		winDir := os.Getenv("SystemRoot")
		if winDir == "" {
			winDir = `C:\Windows`
		}
		cands = append(cands, candidate{"win_temp", "Sistem Geçici Dosyaları (Windows\\Temp)", filepath.Join(winDir, "Temp")})
	} else {
		cands = append(cands, candidate{"unix_tmp", "Geçici Dizin (/tmp)", "/tmp"})
		if home, err := os.UserHomeDir(); err == nil {
			cands = append(cands, candidate{"mac_logs", "Kullanıcı Günlükleri (~/Library/Logs)", filepath.Join(home, "Library/Logs")})
		}
	}

	cutoff := time.Now().Add(-6 * time.Hour)
	var out []DiskCleanupTarget
	for _, c := range cands {
		if _, err := os.Stat(c.path); err != nil {
			continue
		}
		var count int
		var bytes uint64
		_ = filepath.WalkDir(c.path, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if info, iErr := d.Info(); iErr == nil && info.ModTime().Before(cutoff) {
				count++
				bytes += uint64(info.Size())
			}
			if count >= 5000 {
				return filepath.SkipAll
			}
			return nil
		})
		out = append(out, DiskCleanupTarget{
			ID:         c.id,
			Name:       c.name,
			Path:       c.path,
			FileCount:  count,
			TotalBytes: bytes,
		})
	}
	return out
}

// ExecuteDiskCleanup deletes stale files (>6h old) in the specified cleanup target IDs, skipping locked files safely.
func ExecuteDiskCleanup(targetIDs []string) (deletedFiles int, freedBytes uint64) {
	want := make(map[string]bool, len(targetIDs))
	for _, id := range targetIDs {
		want[id] = true
	}
	cutoff := time.Now().Add(-6 * time.Hour)
	for _, t := range ScanDiskCleanup() {
		if len(want) > 0 && !want[t.ID] {
			continue
		}
		_ = filepath.WalkDir(t.Path, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if info, iErr := d.Info(); iErr == nil && info.ModTime().Before(cutoff) {
				sz := uint64(info.Size())
				if os.Remove(p) == nil {
					deletedFiles++
					freedBytes += sz
				}
			}
			return nil
		})
	}
	return deletedFiles, freedBytes
}

func ListNetworkAdapters() []NetAdapterInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []NetAdapterInfo
	for _, ifc := range ifaces {
		if (ifc.Flags & net.FlagLoopback) != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		var addrStrs []string
		for _, a := range addrs {
			addrStrs = append(addrStrs, a.String())
		}
		out = append(out, NetAdapterInfo{
			Name:      ifc.Name,
			MAC:       ifc.HardwareAddr.String(),
			MTU:       ifc.MTU,
			IsUp:      (ifc.Flags & net.FlagUp) != 0,
			Addresses: addrStrs,
		})
	}
	return out
}

func ProbeTCPPortLatency(hostPort string, timeout time.Duration) (time.Duration, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", hostPort, timeout)
	if err != nil {
		return 0, err
	}
	_ = conn.Close()
	return time.Since(start), nil
}
