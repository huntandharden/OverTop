// Package gpuproc turns Windows "GPU Engine" and "GPU Process Memory" performance
// counter instances into per-process GPU usage. The parsing is pure so it can be
// tested on any OS; the counter collection lives in internal/platform/windows.
package gpuproc

import (
	"sort"
	"strconv"
	"strings"
)

// Proc is the GPU usage of one process.
type Proc struct {
	PID            uint32  `json:"pid"`
	Percent        float64 `json:"percent"`          // busiest engine type, like Task Manager
	Engine         string  `json:"engine,omitempty"` // engine type behind Percent (3D, Compute, Copy, VideoDecode...)
	DedicatedBytes uint64  `json:"dedicated_bytes"`
	SharedBytes    uint64  `json:"shared_bytes"`
}

// Instance is one counter instance name with its value.
type Instance struct {
	Name  string
	Value float64
}

// ParseEngine splits "pid_1234_luid_0x0_0x1_phys_0_eng_0_engtype_3D" into pid and engine type.
func ParseEngine(name string) (pid uint32, engine string, ok bool) {
	pid, ok = parsePID(name)
	if !ok {
		return 0, "", false
	}
	i := strings.LastIndex(name, "_engtype_")
	if i < 0 {
		return 0, "", false
	}
	engine = name[i+len("_engtype_"):]
	if engine == "" {
		return 0, "", false
	}
	return pid, engine, true
}

// ParseMemory reads the pid of a "GPU Process Memory" instance name.
func ParseMemory(name string) (uint32, bool) { return parsePID(name) }

func parsePID(name string) (uint32, bool) {
	if !strings.HasPrefix(name, "pid_") {
		return 0, false
	}
	rest := name[4:]
	if j := strings.IndexByte(rest, '_'); j >= 0 {
		rest = rest[:j]
	}
	v, err := strconv.ParseUint(rest, 10, 32)
	if err != nil || v == 0 {
		return 0, false
	}
	return uint32(v), true
}

// Aggregate combines the counters. Utilization is summed per engine type
// (a process can use several engines of one kind) and the busiest type wins,
// capped at 100. Results are sorted by percent then dedicated memory, descending.
func Aggregate(engines, dedicated, shared []Instance) []Proc {
	type acc struct {
		byType map[string]float64
		ded    uint64
		shr    uint64
	}
	m := map[uint32]*acc{}
	get := func(pid uint32) *acc {
		a := m[pid]
		if a == nil {
			a = &acc{byType: map[string]float64{}}
			m[pid] = a
		}
		return a
	}
	for _, e := range engines {
		if pid, typ, ok := ParseEngine(e.Name); ok && e.Value >= 0 {
			get(pid).byType[typ] += e.Value
		}
	}
	for _, d := range dedicated {
		if pid, ok := ParseMemory(d.Name); ok && d.Value >= 0 {
			get(pid).ded += uint64(d.Value)
		}
	}
	for _, d := range shared {
		if pid, ok := ParseMemory(d.Name); ok && d.Value >= 0 {
			get(pid).shr += uint64(d.Value)
		}
	}
	out := make([]Proc, 0, len(m))
	for pid, a := range m {
		p := Proc{PID: pid, DedicatedBytes: a.ded, SharedBytes: a.shr}
		for typ, v := range a.byType {
			if v > p.Percent || (v == p.Percent && typ < p.Engine) {
				p.Percent, p.Engine = v, typ
			}
		}
		if p.Percent > 100 {
			p.Percent = 100
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Percent != out[j].Percent {
			return out[i].Percent > out[j].Percent
		}
		if out[i].DedicatedBytes != out[j].DedicatedBytes {
			return out[i].DedicatedBytes > out[j].DedicatedBytes
		}
		return out[i].PID < out[j].PID
	})
	return out
}
