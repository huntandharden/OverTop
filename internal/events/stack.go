package events

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Call-stack support for ETW events. ETW can attach the caller's stack to an event
// (EVENT_ENABLE_PROPERTY_STACK_TRACE; extended data type STACK_TRACE64). Raw addresses are
// resolved to "module+offset" from the image-load events seen for that PID, and optionally
// to function names through dbghelp (Windows only, OVERTOP_SYMBOLS=1). Resolution is only as
// good as the module list: events from before capture started have no modules and stay raw.
// UNVERIFIED on a real Windows host.

const maxFrames = 32

// ParseStackExt decodes a STACK_TRACE64 extended-data payload: MatchId (u64) then u64 addresses.
func ParseStackExt(data []byte) []uint64 {
	if len(data) < 16 {
		return nil
	}
	data = data[8:]
	var out []uint64
	for len(data) >= 8 && len(out) < maxFrames {
		a := binary.LittleEndian.Uint64(data)
		data = data[8:]
		if a == 0 {
			break
		}
		out = append(out, a)
	}
	return out
}

type module struct {
	base, size uint64
	path       string
}

// ModuleMap remembers loaded images per process so addresses can be attributed to modules.
type ModuleMap struct {
	mu   sync.Mutex
	mods map[uint32][]module
}

func NewModuleMap() *ModuleMap { return &ModuleMap{mods: map[uint32][]module{}} }

const maxModulesPerPID = 2048

func (m *ModuleMap) Add(pid uint32, base, size uint64, path string) {
	if base == 0 || size == 0 || size > 1<<32 || path == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.mods[pid]
	for _, e := range l {
		if e.base == base {
			return
		}
	}
	if len(l) >= maxModulesPerPID {
		return
	}
	l = append(l, module{base, size, path})
	sort.Slice(l, func(i, j int) bool { return l[i].base < l[j].base })
	m.mods[pid] = l
}

func (m *ModuleMap) Remove(pid uint32) {
	m.mu.Lock()
	delete(m.mods, pid)
	m.mu.Unlock()
}

// Lookup returns the module containing addr.
func (m *ModuleMap) Lookup(pid uint32, addr uint64) (path string, base uint64, size uint64, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.mods[pid]
	i := sort.Search(len(l), func(i int) bool { return l[i].base > addr }) - 1
	if i >= 0 && addr < l[i].base+l[i].size {
		return l[i].path, l[i].base, l[i].size, true
	}
	return "", 0, 0, false
}

// Format renders one frame as "name.dll+0xOFFSET" or the raw address.
func (m *ModuleMap) Format(pid uint32, addr uint64) string {
	if path, base, _, ok := m.Lookup(pid, addr); ok {
		name := filepath.Base(strings.ReplaceAll(path, `\`, "/"))
		return fmt.Sprintf("%s+0x%x", name, addr-base)
	}
	return fmt.Sprintf("0x%x", addr)
}

// FormatStack renders frames innermost first, joined by " < ".
func (m *ModuleMap) FormatStack(pid uint32, frames []uint64, sym func(pid uint32, addr uint64) string) []string {
	out := make([]string, 0, len(frames))
	for _, a := range frames {
		s := ""
		if sym != nil {
			s = sym(pid, a)
		}
		if s == "" {
			s = m.Format(pid, a)
		}
		out = append(out, s)
	}
	return out
}
