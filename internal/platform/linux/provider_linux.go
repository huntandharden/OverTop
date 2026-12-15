// Package linux provides non-privileged telemetry from procfs and sysfs.
package linux

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/huntandharden/OverTop/internal/hal"
)

type counters struct{ user, kernel, idle uint64 }
type Provider struct {
	mu                    sync.Mutex
	boot                  time.Time
	hz                    uint64
	last                  time.Time
	cpu                   map[string]counters
	read, written, rx, tx uint64
}

func NewProvider() *Provider {
	p := &Provider{hz: 100}
	// Linux AT_CLKTCK in the 64-bit ELF auxiliary vector.
	aux, _ := os.ReadFile("/proc/self/auxv")
	for len(aux) >= 16 {
		if binary.NativeEndian.Uint64(aux) == 17 {
			if hz := binary.NativeEndian.Uint64(aux[8:]); hz > 0 {
				p.hz = hz
			}
			break
		}
		aux = aux[16:]
	}
	for _, line := range lines("/proc/stat") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			p.boot = time.Unix(int64(num(v)), 0)
		}
	}
	return p
}
func (*Provider) Name() string { return "linux-procfs" }
func (*Provider) Close() error { return nil }
func lines(path string) []string {
	data, _ := os.ReadFile(path)
	return strings.Split(string(data), "\n")
}
func num(s string) uint64 { n, _ := strconv.ParseUint(s, 10, 64); return n }
func delta(n, old uint64) uint64 {
	if n < old {
		return 0
	}
	return n - old
}

func memory() hal.MemoryStats {
	m := map[string]uint64{}
	for _, line := range lines("/proc/meminfo") {
		f := strings.Fields(line)
		if len(f) >= 2 {
			m[f[0]] = num(f[1]) * 1024
		}
	}
	s := hal.MemoryStats{TotalBytes: m["MemTotal:"], AvailableBytes: m["MemAvailable:"],
		CachedBytes: m["Cached:"], SwapTotalBytes: m["SwapTotal:"], SwapUsedBytes: delta(m["SwapTotal:"], m["SwapFree:"]), PressureLevel: "normal"}
	s.UsedBytes = delta(s.TotalBytes, s.AvailableBytes)
	if s.TotalBytes > 0 {
		s.UsedPercent = 100 * float64(s.UsedBytes) / float64(s.TotalBytes)
	}
	if s.UsedPercent >= 95 {
		s.PressureLevel = "critical"
	} else if s.UsedPercent >= 85 {
		s.PressureLevel = "warn"
	}
	return s
}

func (p *Provider) SampleSystem(ctx context.Context) (*hal.SystemSample, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	host, _ := os.Hostname()
	s := &hal.SystemSample{Timestamp: now, Hostname: host, OS: "linux", Arch: runtime.GOARCH, Memory: memory()}
	if up := strings.Fields(lines("/proc/uptime")[0]); len(up) > 0 {
		v, _, _ := strings.Cut(up[0], ".")
		s.UptimeSeconds = num(v)
	}
	cur := map[string]counters{}
	for _, line := range lines("/proc/stat") {
		if !strings.HasPrefix(line, "cpu") {
			break
		}
		f := strings.Fields(line)
		if len(f) < 9 {
			continue
		}
		c := counters{num(f[1]) + num(f[2]), num(f[3]) + num(f[6]) + num(f[7]) + num(f[8]), num(f[4]) + num(f[5])}
		cur[f[0]] = c
		prev := p.cpu[f[0]]
		u, k := delta(c.user, prev.user), delta(c.kernel, prev.kernel)
		total := float64(u + k + delta(c.idle, prev.idle))
		core := hal.CoreSample{}
		if total > 0 {
			core.UserPercent = 100 * float64(u) / total
			core.KernelPercent = 100 * float64(k) / total
			core.UsagePercent = 100 * float64(u+k) / total
		}
		if f[0] == "cpu" {
			s.CPUTotalPercent = core.UsagePercent
			continue
		}
		core.Index = int(num(f[0][3:]))
		s.Cores = append(s.Cores, core)
	}
	if len(s.Cores) == 0 || s.Memory.TotalBytes == 0 {
		return nil, fmt.Errorf("Linux requires readable /proc/stat and /proc/meminfo")
	}
	p.cpu = cur
	for _, line := range lines("/proc/net/dev") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "lo" {
			continue
		}
		if f := strings.Fields(rest); len(f) >= 9 {
			s.Network.RxBytesTotal += num(f[0])
			s.Network.TxBytesTotal += num(f[8])
		}
	}
	for _, line := range lines("/proc/diskstats") {
		f := strings.Fields(line)
		if len(f) < 10 || strings.HasPrefix(f[2], "loop") || strings.HasPrefix(f[2], "ram") {
			continue
		}
		// Count whole backing devices once, excluding partitions and mapped layers.
		if _, err := os.Stat(filepath.Join("/sys/block", f[2], "device")); err != nil {
			continue
		}
		s.Disk.ReadBytesTotal += 512 * num(f[5])
		s.Disk.WriteBytesTotal += 512 * num(f[9])
	}
	if sec := now.Sub(p.last).Seconds(); !p.last.IsZero() && sec > 0 {
		s.Disk.ReadBytesPerSec = float64(delta(s.Disk.ReadBytesTotal, p.read)) / sec
		s.Disk.WriteBytesPerSec = float64(delta(s.Disk.WriteBytesTotal, p.written)) / sec
		s.Network.RxBytesPerSec = float64(delta(s.Network.RxBytesTotal, p.rx)) / sec
		s.Network.TxBytesPerSec = float64(delta(s.Network.TxBytesTotal, p.tx)) / sec
	}
	p.last, p.read, p.written, p.rx, p.tx = now, s.Disk.ReadBytesTotal, s.Disk.WriteBytesTotal, s.Network.RxBytesTotal, s.Network.TxBytesTotal
	return s, nil
}

func (*Provider) HardwareInfo(context.Context) (*hal.HardwareInventory, error) {
	h := &hal.HardwareInventory{CPUModel: runtime.GOARCH, LogicalCores: runtime.NumCPU(), TotalRAMBytes: memory().TotalBytes}
	for _, line := range lines("/proc/cpuinfo") {
		key, val, _ := strings.Cut(line, ":")
		switch strings.TrimSpace(key) {
		case "model name", "Hardware":
			h.CPUModel = strings.TrimSpace(val)
		case "vendor_id":
			h.CPUVendor = strings.TrimSpace(val)
		}
		if line == "" {
			break
		}
	}
	return h, nil
}
func (*Provider) ReadSensors(ctx context.Context) ([]hal.SensorReading, error) {
	var result []hal.SensorReading
	files, _ := filepath.Glob("/sys/class/thermal/thermal_zone*/temp")
	for _, path := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		temp, err := strconv.Atoi(strings.TrimSpace(lines(path)[0]))
		if err != nil {
			continue
		}
		dir := filepath.Dir(path)
		result = append(result, hal.SensorReading{ID: filepath.Base(dir), Name: lines(filepath.Join(dir, "type"))[0], Category: "temperature", Unit: "°C", Value: float64(temp) / 1000})
	}
	return result, nil
}
