//go:build darwin

package darwin

import (
	"context"
	"encoding/binary"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/huntandharden/OverTop/internal/hal"
	"golang.org/x/sys/unix"
)

type ioKitFuncs struct {
	once sync.Once
	ok   bool

	ioServiceMatching           func(name string) uintptr
	ioServiceGetMatchingService func(mainPort uint32, matching uintptr) uint32
	ioServiceOpen               func(service uint32, owningTask uint32, connType uint32, connect *uint32) int32
	ioServiceClose              func(connect uint32) int32
	ioObjectRelease             func(object uint32) int32
	ioConnectCallStructMethod   func(conn uint32, selector uint32, inStruct uintptr, inSize uintptr, outStruct uintptr, outSize *uintptr) int32
}

var iokit ioKitFuncs

func initIOKit() bool {
	iokit.once.Do(func() {
		lib, err := purego.Dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			return
		}
		purego.RegisterLibFunc(&iokit.ioServiceMatching, lib, "IOServiceMatching")
		purego.RegisterLibFunc(&iokit.ioServiceGetMatchingService, lib, "IOServiceGetMatchingService")
		purego.RegisterLibFunc(&iokit.ioServiceOpen, lib, "IOServiceOpen")
		purego.RegisterLibFunc(&iokit.ioServiceClose, lib, "IOServiceClose")
		purego.RegisterLibFunc(&iokit.ioObjectRelease, lib, "IOObjectRelease")
		purego.RegisterLibFunc(&iokit.ioConnectCallStructMethod, lib, "IOConnectCallStructMethod")
		iokit.ok = true
	})
	return iokit.ok
}

// AppleSMC key data structure (80 bytes on 64-bit macOS)
type smcKeyData struct {
	Key        uint32
	Vers       [6]byte
	Pad0       [2]byte
	PLimitData [16]byte
	KeyInfo    struct {
		DataSize       uint32
		DataType       uint32
		DataAttributes byte
		Pad1           [3]byte
	}
	Result byte
	Status byte
	Data8  byte
	Pad2   byte
	Data32 uint32
	Bytes  [32]byte
}

func (p *Provider) ReadSensors(ctx context.Context) ([]hal.SensorReading, error) {
	var out []hal.SensorReading
	if !initIOKit() || !initLibSystem() {
		return out, nil
	}

	matching := iokit.ioServiceMatching("AppleSMC")
	if matching == 0 {
		return out, nil
	}
	svc := iokit.ioServiceGetMatchingService(0, matching)
	if svc == 0 {
		return out, nil
	}
	defer iokit.ioObjectRelease(svc)

	var conn uint32
	if iokit.ioServiceOpen(svc, sysLib.machTaskSelf(), 0, &conn) != 0 || conn == 0 {
		return out, nil
	}
	defer iokit.ioServiceClose(conn)

	// Common Intel & Apple Silicon SMC keys for CPU/GPU temp, total system watts, and fan RPMs.
	probes := []struct {
		key      string
		category string
		name     string
		unit     string
	}{
		{"TC0P", "temperature", "CPU Proximity Temp", "C"},
		{"Tp09", "temperature", "Apple Silicon CPU Die Temp", "C"},
		{"Tp01", "temperature", "CPU Performance Core Temp", "C"},
		{"TG0P", "temperature", "GPU Proximity Temp", "C"},
		{"Tg05", "temperature", "Apple Silicon GPU Temp", "C"},
		{"PSTR", "power", "System Total Power", "W"},
		{"F0Ac", "fan", "Cooling Fan #0", "RPM"},
		{"F1Ac", "fan", "Cooling Fan #1", "RPM"},
	}

	for _, pr := range probes {
		if val, ok := readSMCKey(conn, pr.key); ok && val > 0 && val < 25000 {
			out = append(out, hal.SensorReading{
				ID:       "smc." + strings.ToLower(pr.key),
				Category: pr.category,
				Name:     pr.name,
				Value:    val,
				Unit:     pr.unit,
			})
		}
	}
	return out, nil
}

func readSMCKey(conn uint32, key string) (float64, bool) {
	if len(key) != 4 {
		return 0, false
	}
	const kernelIndexSMC = 2
	const smcCmdReadKeyInfo = 9
	const smcCmdReadBytes = 5

	keyU32 := binary.BigEndian.Uint32([]byte(key))
	var in, out smcKeyData
	in.Key = keyU32
	in.Data8 = smcCmdReadKeyInfo
	outSize := unsafe.Sizeof(out)

	kr := iokit.ioConnectCallStructMethod(conn, kernelIndexSMC, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in), uintptr(unsafe.Pointer(&out)), &outSize)
	if kr != 0 || out.KeyInfo.DataSize == 0 || out.KeyInfo.DataSize > 32 {
		return 0, false
	}

	in2 := smcKeyData{
		Key:   keyU32,
		Data8: smcCmdReadBytes,
	}
	in2.KeyInfo.DataSize = out.KeyInfo.DataSize
	var out2 smcKeyData
	outSize2 := unsafe.Sizeof(out2)
	kr = iokit.ioConnectCallStructMethod(conn, kernelIndexSMC, uintptr(unsafe.Pointer(&in2)), unsafe.Sizeof(in2), uintptr(unsafe.Pointer(&out2)), &outSize2)
	if kr != 0 {
		return 0, false
	}

	var dt [4]byte
	binary.BigEndian.PutUint32(dt[:], out.KeyInfo.DataType)
	dtype := strings.TrimSpace(string(dt[:]))

	switch dtype {
	case "sp78": // Signed 7.8 fixed-point temperature
		raw := int16(binary.BigEndian.Uint16(out2.Bytes[:2]))
		return float64(raw) / 256.0, true
	case "fpe2": // Unsigned 14.2 fixed-point fan RPM
		raw := binary.BigEndian.Uint16(out2.Bytes[:2])
		return float64(raw) / 4.0, true
	case "flt": // Little-endian IEEE-754 float32 (Apple Silicon temperatures, power, fans)
		bits := binary.LittleEndian.Uint32(out2.Bytes[:4])
		val := *(*float32)(unsafe.Pointer(&bits))
		return float64(val), true
	}
	return 0, false
}

func (p *Provider) HardwareInfo(ctx context.Context) (*hal.HardwareInventory, error) {
	brand, _ := unix.Sysctl("machdep.cpu.brand_string")
	model, _ := unix.Sysctl("hw.model")
	phys, _ := unix.SysctlUint32("hw.physicalcpu")
	logical, _ := unix.SysctlUint32("hw.logicalcpu")
	memTotal, _ := unix.SysctlUint64("hw.memsize")

	if brand == "" {
		brand = model
	}
	vendor := "Apple"
	if strings.Contains(strings.ToLower(brand), "intel") {
		vendor = "Intel"
	}

	var disks []hal.DiskDevice
	var stat unix.Statfs_t
	if unix.Statfs("/", &stat) == nil {
		disks = append(disks, hal.DiskDevice{
			Name:         "Macintosh HD",
			Model:        model,
			MountOrDrive: "/",
			Filesystem:   cString(stat.Fstypename[:]),
			TotalBytes:   stat.Blocks * uint64(stat.Bsize),
			FreeBytes:    stat.Bavail * uint64(stat.Bsize),
			HealthStatus: "OK",
		})
	}

	return &hal.HardwareInventory{
		CPUModel:         strings.TrimSpace(brand),
		CPUVendor:        vendor,
		PhysicalCores:    int(phys),
		LogicalCores:     int(logical),
		PerformanceCores: p.pCores,
		EfficiencyCores:  p.eCores,
		BoardOrSoC:       strings.TrimSpace(model),
		TotalRAMBytes:    memTotal,
		Disks:            disks,
		GPUs:             queryDarwinGPUs(),
	}, nil
}

func queryDarwinGPUs() []hal.GPUStats {
	brand, _ := unix.Sysctl("machdep.cpu.brand_string")
	memTotal, _ := unix.SysctlUint64("hw.memsize")
	if runtime.GOARCH == "arm64" {
		if brand == "" {
			brand = "Apple Silicon Integrated GPU"
		} else {
			brand = brand + " Integrated GPU"
		}
		return []hal.GPUStats{
			{
				Index:          0,
				Name:           brand,
				Vendor:         "Apple",
				VRAMTotalBytes: memTotal, // Unified Memory Architecture
			},
		}
	}
	return nil
}
