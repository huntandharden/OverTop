//go:build windows

package windows

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"github.com/huntandharden/OverTop/internal/hal"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	afInet              = 2
	afInet6             = 23
	tcpTableOwnerPidAll = 5
	udpTableOwnerPid    = 1
)

type mibTcpRowOwnerPid struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

type mibTcp6RowOwnerPid struct {
	LocalAddr     [16]byte
	LocalScopeId  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeId uint32
	RemotePort    uint32
	State         uint32
	OwningPid     uint32
}

type mibUdpRowOwnerPid struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPid uint32
}

type mibUdp6RowOwnerPid struct {
	LocalAddr    [16]byte
	LocalScopeId uint32
	LocalPort    uint32
	OwningPid    uint32
}

func (p *Provider) ListPorts(ctx context.Context) ([]hal.PortBinding, error) {
	procs, _ := p.ListProcesses(ctx)
	pidNames := make(map[uint32]string, len(procs))
	for _, ps := range procs {
		pidNames[ps.PID] = ps.Name
	}

	var out []hal.PortBinding
	out = append(out, queryTCP4(pidNames)...)
	out = append(out, queryTCP6(pidNames)...)
	out = append(out, queryUDP4(pidNames)...)
	out = append(out, queryUDP6(pidNames)...)

	sort.Slice(out, func(i, j int) bool {
		if out[i].LocalPort != out[j].LocalPort {
			return out[i].LocalPort < out[j].LocalPort
		}
		return out[i].Protocol < out[j].Protocol
	})
	return out, nil
}

func queryTCP4(names map[uint32]string) []hal.PortBinding {
	var size uint32
	procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPidAll, 0)
	if size == 0 {
		return nil
	}
	buf := make([]byte, size)
	r1, _, _ := procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet,
		tcpTableOwnerPidAll,
		0,
	)
	if r1 != 0 {
		return nil
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	offset := unsafe.Sizeof(uint32(0))
	rowSize := unsafe.Sizeof(mibTcpRowOwnerPid{})
	out := make([]hal.PortBinding, 0, count)
	for i := uint32(0); i < count; i++ {
		pos := offset + uintptr(i)*rowSize
		if pos+rowSize > uintptr(len(buf)) {
			break
		}
		row := (*mibTcpRowOwnerPid)(unsafe.Pointer(&buf[pos]))
		out = append(out, hal.PortBinding{
			Protocol:   "tcp",
			LocalIP:    ipv4FromUint32(row.LocalAddr),
			LocalPort:  ntohs(uint16(row.LocalPort)),
			RemoteIP:   ipv4FromUint32(row.RemoteAddr),
			RemotePort: ntohs(uint16(row.RemotePort)),
			State:      formatTCPState(row.State),
			PID:        row.OwningPid,
			Process:    names[row.OwningPid],
		})
	}
	return out
}

func queryTCP6(names map[uint32]string) []hal.PortBinding {
	var size uint32
	procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet6, tcpTableOwnerPidAll, 0)
	if size == 0 {
		return nil
	}
	buf := make([]byte, size)
	r1, _, _ := procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet6,
		tcpTableOwnerPidAll,
		0,
	)
	if r1 != 0 {
		return nil
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	offset := unsafe.Sizeof(uint32(0))
	rowSize := unsafe.Sizeof(mibTcp6RowOwnerPid{})
	out := make([]hal.PortBinding, 0, count)
	for i := uint32(0); i < count; i++ {
		pos := offset + uintptr(i)*rowSize
		if pos+rowSize > uintptr(len(buf)) {
			break
		}
		row := (*mibTcp6RowOwnerPid)(unsafe.Pointer(&buf[pos]))
		out = append(out, hal.PortBinding{
			Protocol:   "tcp6",
			LocalIP:    net.IP(row.LocalAddr[:]).String(),
			LocalPort:  ntohs(uint16(row.LocalPort)),
			RemoteIP:   net.IP(row.RemoteAddr[:]).String(),
			RemotePort: ntohs(uint16(row.RemotePort)),
			State:      formatTCPState(row.State),
			PID:        row.OwningPid,
			Process:    names[row.OwningPid],
		})
	}
	return out
}

func queryUDP4(names map[uint32]string) []hal.PortBinding {
	var size uint32
	procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, udpTableOwnerPid, 0)
	if size == 0 {
		return nil
	}
	buf := make([]byte, size)
	r1, _, _ := procGetExtendedUdpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet,
		udpTableOwnerPid,
		0,
	)
	if r1 != 0 {
		return nil
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	offset := unsafe.Sizeof(uint32(0))
	rowSize := unsafe.Sizeof(mibUdpRowOwnerPid{})
	out := make([]hal.PortBinding, 0, count)
	for i := uint32(0); i < count; i++ {
		pos := offset + uintptr(i)*rowSize
		if pos+rowSize > uintptr(len(buf)) {
			break
		}
		row := (*mibUdpRowOwnerPid)(unsafe.Pointer(&buf[pos]))
		out = append(out, hal.PortBinding{
			Protocol:  "udp",
			LocalIP:   ipv4FromUint32(row.LocalAddr),
			LocalPort: ntohs(uint16(row.LocalPort)),
			State:     "LISTEN",
			PID:       row.OwningPid,
			Process:   names[row.OwningPid],
		})
	}
	return out
}

func queryUDP6(names map[uint32]string) []hal.PortBinding {
	var size uint32
	procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet6, udpTableOwnerPid, 0)
	if size == 0 {
		return nil
	}
	buf := make([]byte, size)
	r1, _, _ := procGetExtendedUdpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet6,
		udpTableOwnerPid,
		0,
	)
	if r1 != 0 {
		return nil
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	offset := unsafe.Sizeof(uint32(0))
	rowSize := unsafe.Sizeof(mibUdp6RowOwnerPid{})
	out := make([]hal.PortBinding, 0, count)
	for i := uint32(0); i < count; i++ {
		pos := offset + uintptr(i)*rowSize
		if pos+rowSize > uintptr(len(buf)) {
			break
		}
		row := (*mibUdp6RowOwnerPid)(unsafe.Pointer(&buf[pos]))
		out = append(out, hal.PortBinding{
			Protocol:  "udp6",
			LocalIP:   net.IP(row.LocalAddr[:]).String(),
			LocalPort: ntohs(uint16(row.LocalPort)),
			State:     "LISTEN",
			PID:       row.OwningPid,
			Process:   names[row.OwningPid],
		})
	}
	return out
}

func ipv4FromUint32(v uint32) string {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return net.IPv4(b[0], b[1], b[2], b[3]).String()
}

func ntohs(v uint16) uint16 {
	return (v>>8)&0xff | (v&0xff)<<8
}

func formatTCPState(st uint32) string {
	switch st {
	case 1:
		return "CLOSED"
	case 2:
		return "LISTEN"
	case 3:
		return "SYN_SENT"
	case 4:
		return "SYN_RCVD"
	case 5:
		return "ESTABLISHED"
	case 6:
		return "FIN_WAIT1"
	case 7:
		return "FIN_WAIT2"
	case 8:
		return "CLOSE_WAIT"
	case 9:
		return "CLOSING"
	case 10:
		return "LAST_ACK"
	case 11:
		return "TIME_WAIT"
	case 12:
		return "DELETE_TCB"
	default:
		return fmt.Sprintf("STATE_%d", st)
	}
}

type systemPowerStatus struct {
	ACLineStatus        byte
	BatteryFlag         byte
	BatteryLifePercent  byte
	SystemStatusFlag    byte
	BatteryLifeTime     uint32
	BatteryFullLifeTime uint32
}

func (p *Provider) ReadSensors(ctx context.Context) ([]hal.SensorReading, error) {
	var sensors []hal.SensorReading

	freqs := queryCoreFrequencies(runtime.NumCPU())
	for i, f := range freqs {
		if f > 0 {
			sensors = append(sensors, hal.SensorReading{
				ID:       fmt.Sprintf("cpu.core.%d.clock", i),
				Category: "clock",
				Name:     fmt.Sprintf("CPU Core #%d Clock", i),
				Value:    float64(f),
				Unit:     "MHz",
			})
		}
	}

	var sps systemPowerStatus
	if r, _, _ := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&sps))); r != 0 {
		if sps.BatteryFlag != 128 && sps.BatteryLifePercent <= 100 {
			sensors = append(sensors, hal.SensorReading{
				ID:       "battery.charge",
				Category: "battery",
				Name:     "Battery Charge",
				Value:    float64(sps.BatteryLifePercent),
				Unit:     "%",
			})
		}
	}
	return sensors, nil
}

func (p *Provider) HardwareInfo(ctx context.Context) (*hal.HardwareInventory, error) {
	cpuName := readRegistryString(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "ProcessorNameString")
	cpuVendor := readRegistryString(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "VendorIdentifier")
	boardVendor := readRegistryString(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, "BaseBoardManufacturer")
	boardProd := readRegistryString(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, "BaseBoardProduct")

	mem := queryMemoryStats()
	eMap := p.efficiency
	eCount := len(eMap)
	logical := runtime.NumCPU()
	pCount := logical - eCount

	return &hal.HardwareInventory{
		CPUModel:         strings.TrimSpace(cpuName),
		CPUVendor:        strings.TrimSpace(cpuVendor),
		PhysicalCores:    logical,
		LogicalCores:     logical,
		PerformanceCores: pCount,
		EfficiencyCores:  eCount,
		BoardOrSoC:       strings.TrimSpace(boardVendor + " " + boardProd),
		TotalRAMBytes:    mem.TotalBytes,
		Disks:            enumerateWindowsDrives(),
		GPUs:             queryDXGIGPUs(),
	}, nil
}

func readRegistryString(root registry.Key, path, valueName string) string {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	val, _, err := k.GetStringValue(valueName)
	if err != nil {
		return ""
	}
	return val
}

func enumerateWindowsDrives() []hal.DiskDevice {
	var buf [256]uint16
	n, err := windows.GetLogicalDriveStrings(uint32(len(buf)), &buf[0])
	if err != nil || n == 0 {
		return nil
	}

	var disks []hal.DiskDevice
	raw := buf[:n]
	start := 0
	for i, ch := range raw {
		if ch == 0 {
			if i > start {
				drive := windows.UTF16ToString(raw[start:i])
				var freeAvail, totalBytes, totalFree uint64
				drivePtr, _ := windows.UTF16PtrFromString(drive)
				if windows.GetDiskFreeSpaceEx(drivePtr, &freeAvail, &totalBytes, &totalFree) == nil && totalBytes > 0 {
					var volName [128]uint16
					var fsName [64]uint16
					_ = windows.GetVolumeInformation(drivePtr, &volName[0], uint32(len(volName)), nil, nil, nil, &fsName[0], uint32(len(fsName)))
					label := windows.UTF16ToString(volName[:])
					if label == "" {
						label = drive
					}
					disks = append(disks, hal.DiskDevice{
						Name:         label,
						Model:        "Local Volume",
						MountOrDrive: drive,
						Filesystem:   windows.UTF16ToString(fsName[:]),
						TotalBytes:   totalBytes,
						FreeBytes:    totalFree,
						HealthStatus: "OK",
					})
				}
			}
			start = i + 1
		}
	}
	return disks
}

// Pure-Go COM call to IDXGIFactory1::EnumAdapters1 to read GPU names and VRAM without CGO.
var iidIDXGIFactory1 = windows.GUID{
	Data1: 0x770aae78,
	Data2: 0xf26f,
	Data3: 0x4dba,
	Data4: [8]byte{0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87},
}

type dxgiFactory1Vtbl struct {
	QueryInterface          uintptr
	AddRef                  uintptr
	Release                 uintptr
	SetPrivateData          uintptr
	SetPrivateDataInterface uintptr
	GetPrivateData          uintptr
	GetParent               uintptr
	EnumAdapters            uintptr
	MakeWindowAssociation   uintptr
	GetWindowAssociation    uintptr
	CreateSwapChain         uintptr
	CreateSoftwareAdapter   uintptr
	EnumAdapters1           uintptr
}

type dxgiAdapter1Vtbl struct {
	QueryInterface          uintptr
	AddRef                  uintptr
	Release                 uintptr
	SetPrivateData          uintptr
	SetPrivateDataInterface uintptr
	GetPrivateData          uintptr
	GetParent               uintptr
	EnumOutputs             uintptr
	GetDesc                 uintptr
	CheckInterfaceSupport   uintptr
	GetDesc1                uintptr
}

type dxgiAdapterDesc1 struct {
	Description           [128]uint16
	VendorId              uint32
	DeviceId              uint32
	SubSysId              uint32
	Revision              uint32
	DedicatedVideoMemory  uintptr
	DedicatedSystemMemory uintptr
	SharedSystemMemory    uintptr
	AdapterLuid           [8]byte
	Flags                 uint32
}

func queryDXGIGPUs() []hal.GPUStats {
	if procCreateDXGIFactory1.Find() != nil {
		return nil
	}
	var factoryPtr unsafe.Pointer
	hr, _, _ := procCreateDXGIFactory1.Call(
		uintptr(unsafe.Pointer(&iidIDXGIFactory1)),
		uintptr(unsafe.Pointer(&factoryPtr)),
	)
	if hr != 0 || factoryPtr == nil {
		return nil
	}
	factoryVtbl := *(**dxgiFactory1Vtbl)(factoryPtr)
	defer syscall.SyscallN(factoryVtbl.Release, uintptr(factoryPtr))

	var gpus []hal.GPUStats
	const dxgiAdapterFlagSoftware = 2

	for idx := uint32(0); idx < 8; idx++ {
		var adapterPtr unsafe.Pointer
		r, _, _ := syscall.SyscallN(factoryVtbl.EnumAdapters1, uintptr(factoryPtr), uintptr(idx), uintptr(unsafe.Pointer(&adapterPtr)))
		if r != 0 || adapterPtr == nil {
			break
		}
		adapterVtbl := *(**dxgiAdapter1Vtbl)(adapterPtr)
		var desc dxgiAdapterDesc1
		rDesc, _, _ := syscall.SyscallN(adapterVtbl.GetDesc1, uintptr(adapterPtr), uintptr(unsafe.Pointer(&desc)))
		syscall.SyscallN(adapterVtbl.Release, uintptr(adapterPtr))
		if rDesc != 0 || (desc.Flags&dxgiAdapterFlagSoftware) != 0 {
			continue
		}
		name := windows.UTF16ToString(desc.Description[:])
		gpus = append(gpus, hal.GPUStats{
			Index:          len(gpus),
			Name:           name,
			Vendor:         vendorFromPCIID(desc.VendorId),
			VRAMTotalBytes: uint64(desc.DedicatedVideoMemory),
		})
	}
	return gpus
}

func vendorFromPCIID(id uint32) string {
	switch id {
	case 0x10DE:
		return "NVIDIA"
	case 0x1002, 0x1022:
		return "AMD"
	case 0x8086:
		return "Intel"
	case 0x1414:
		return "Microsoft"
	default:
		return fmt.Sprintf("0x%04x", id)
	}
}

// detectHybridEfficiencyCores inspects Win32 SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX
// (RelationProcessorCore = 0) to distinguish Intel Hybrid P-Cores (higher EfficiencyClass)
// from E-Cores (EfficiencyClass == 0 when heterogeneous classes exist).
func detectHybridEfficiencyCores() map[int]bool {
	out := make(map[int]bool)
	if procGetLogicalProcessorInformationEx.Find() != nil {
		return out
	}
	const relationProcessorCore = 0
	var needed uint32
	procGetLogicalProcessorInformationEx.Call(relationProcessorCore, 0, uintptr(unsafe.Pointer(&needed)))
	if needed == 0 {
		return out
	}
	buf := make([]byte, needed)
	r1, _, _ := procGetLogicalProcessorInformationEx.Call(
		relationProcessorCore,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r1 == 0 {
		return out
	}

	type coreClassMask struct {
		effClass byte
		mask     uint64
	}
	var parsed []coreClassMask
	var maxClass byte

	pos := uintptr(0)
	limit := uintptr(needed)
	for pos+8 <= limit {
		rel := *(*uint32)(unsafe.Pointer(&buf[pos]))
		size := *(*uint32)(unsafe.Pointer(&buf[pos+4]))
		if size == 0 || pos+uintptr(size) > limit {
			break
		}
		// PROCESSOR_RELATIONSHIP starts at pos+8:
		// Flags (1 byte), EfficiencyClass (1 byte), Reserved[20], GroupCount (uint16), GroupMask[0] (Mask uintptr at +32, Group uint16 at +40).
		if rel == relationProcessorCore && size >= 40 {
			eff := buf[pos+9]
			mask := uint64(*(*uintptr)(unsafe.Pointer(&buf[pos+32])))
			if eff > maxClass {
				maxClass = eff
			}
			parsed = append(parsed, coreClassMask{effClass: eff, mask: mask})
		}
		pos += uintptr(size)
	}

	// Only flag E-cores when heterogeneous core classes exist (maxClass > 0).
	if maxClass > 0 {
		for _, item := range parsed {
			if item.effClass == 0 {
				for bit := 0; bit < 64; bit++ {
					if (item.mask & (uint64(1) << uint(bit))) != 0 {
						out[bit] = true
					}
				}
			}
		}
	}
	return out
}
