package procmon

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/huntandharden/OverTop/internal/events"
	"github.com/huntandharden/OverTop/internal/hal"
)

// Category matches Sysinternals Process Monitor's 4 core event classes.
type Category string

const (
	CatProcess    Category = "Process"
	CatFileSystem Category = "FileSystem"
	CatRegistry   Category = "Registry"
	CatNetwork    Category = "Network"
)

// Event represents a single captured OS activity record in the Procmon timeline.
type Event struct {
	Seq         uint64    `json:"seq"`
	Timestamp   time.Time `json:"timestamp"`
	Category    Category  `json:"category"`
	ProcessName string    `json:"process_name"`
	PID         uint32    `json:"pid,omitempty"`
	PIDKnown    bool      `json:"pid_known"`
	Source      string    `json:"source"`
	Measurement string    `json:"measurement"`
	IntervalMs  int       `json:"interval_ms,omitempty"`
	Operation   string    `json:"operation"`
	Path        string    `json:"path"`
	Result      string    `json:"result"`
	Detail      string    `json:"detail"`
}

// FilterRule mirrors Sysinternals Procmon rule expressions (Column + Relation + Value -> Include/Exclude).
type FilterRule struct {
	Field    string `json:"field"`    // process, pid, category, operation, path, result, detail
	Relation string `json:"relation"` // is, is_not, contains, not_contains, begins_with, ends_with
	Value    string `json:"value"`
	Action   string `json:"action"` // include, exclude
}

// FilterConfig controls active category pills and rule-based filtering.
type FilterConfig struct {
	ShowProcess    bool         `json:"show_process"`
	ShowFileSystem bool         `json:"show_filesystem"`
	ShowRegistry   bool         `json:"show_registry"`
	ShowNetwork    bool         `json:"show_network"`
	QuickSearch    string       `json:"quick_search"`
	Rules          []FilterRule `json:"rules"`
}

func DefaultFilterConfig() FilterConfig {
	return FilterConfig{
		ShowProcess:    true,
		ShowFileSystem: true,
		ShowRegistry:   true,
		ShowNetwork:    true,
	}
}

// ProcessActivitySummary aggregates captured event counts per process (Procmon Tools -> Process Activity Summary).
type ProcessActivitySummary struct {
	PID            uint32 `json:"pid"`
	ProcessName    string `json:"process_name"`
	ProcessEvents  int    `json:"process_events"`
	FileEvents     int    `json:"file_events"`
	RegistryEvents int    `json:"registry_events"`
	NetworkEvents  int    `json:"network_events"`
	TotalEvents    int    `json:"total_events"`
}

// Monitor runs a driverless real-time activity capture across Process, FileSystem, Registry/Plist, and Network.
type Monitor struct {
	prov hal.Provider

	mu        sync.RWMutex
	capturing bool
	cancelFn  context.CancelFunc
	wg        sync.WaitGroup

	maxEvents int
	events    []Event
	filter    FilterConfig
	seq       atomic.Uint64
	revision  atomic.Uint64

	// native is true while an OS event feed (ETW, proc connector) supplies exact
	// process start/exit events; polling then does not duplicate them.
	native atomic.Bool
	// nativeErr is why the native feed is not running (empty while it runs or before Start).
	nativeErr atomic.Value // string

	prevProcs map[uint32]hal.ProcessSnapshot
	prevPorts map[string]hal.PortBinding
}

func NewMonitor(prov hal.Provider, maxBuffer int) *Monitor {
	if maxBuffer <= 500 {
		maxBuffer = 5000
	}
	return &Monitor{
		prov:      prov,
		maxEvents: maxBuffer,
		events:    make([]Event, 0, 1024),
		filter:    DefaultFilterConfig(),
	}
}

// Start begins live event capture across all 4 domains.
func (m *Monitor) Start(parent context.Context) {
	m.mu.Lock()
	if m.capturing {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(parent)
	m.cancelFn = cancel
	m.capturing = true
	m.mu.Unlock()

	// 1. Process & Network delta poller (650ms cadence)
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.seedBaselines(ctx)
		ticker := time.NewTicker(650 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.pollProcessesAndNetwork(ctx)
			}
		}
	}()

	// 2. OS-native FileSystem & Registry/Plist watchers
	m.startPlatformWatchers(ctx)

	// 3. Exact process start/exit events from the OS where available. On failure (no
	// privileges, unsupported platform) the polling above keeps working unchanged.
	m.nativeErr.Store("")
	if col, err := events.New(); err == nil {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			defer m.native.Store(false)
			if err := col.Run(ctx, func() { m.native.Store(true) }, func(ev events.Event) { m.recordNative(col.Name(), ev) }); err != nil && ctx.Err() == nil {
				m.nativeErr.Store(err.Error())
			}
		}()
	} else {
		m.nativeErr.Store(err.Error())
	}
}

// NativeError explains why the OS event feed is not running ("" when it runs or capture is
// off). Capture continues with polling in that case.
func (m *Monitor) NativeError() string {
	v, _ := m.nativeErr.Load().(string)
	return v
}

// NativeSource reports whether an OS event feed is active (false: polling only).
func (m *Monitor) NativeSource() bool { return m.native.Load() }

func (m *Monitor) recordNative(source string, ev events.Event) {
	name := filepath.Base(strings.ReplaceAll(ev.Image, `\`, "/"))
	if ev.Image == "" {
		name = ""
	}
	// Resolved call stack (ETW stack tracing, opt-in) rides along in the Detail column.
	stack := func(d string) string {
		if len(ev.Stack) == 0 {
			return d
		}
		fr := ev.Stack
		if len(fr) > 8 {
			fr = fr[:8]
		}
		return d + " | Stack: " + strings.Join(fr, " < ")
	}
	switch ev.Kind {
	case events.ProcessStart:
		detail := fmt.Sprintf("Parent PID=%d", ev.PPID)
		if ev.CommandLine != "" {
			detail += ", Cmd=" + ev.CommandLine
		}
		m.record(CatProcess, ev.PID, name, "Process Create", ev.Image, "SUCCESS", stack(detail), source, "event", 0)
	case events.ProcessExit:
		m.record(CatProcess, ev.PID, name, "Process Exit", ev.Image, "EXIT", stack(fmt.Sprintf("Exit code=%d", ev.ExitCode)), source, "event", 0)
	case events.ImageLoad:
		m.record(CatProcess, ev.PID, name, "Image Load", ev.Path, "SUCCESS", stack(fmt.Sprintf("TID=%d", ev.TID)), source, "event", 0)
	case events.FileOp:
		m.record(CatFileSystem, ev.PID, name, ev.Op, ev.Path, "SUCCESS", stack(fmt.Sprintf("TID=%d", ev.TID)), source, "event", 0)
	case events.RegistryOp:
		m.record(CatRegistry, ev.PID, name, ev.Op, ev.Path, "SUCCESS", stack(fmt.Sprintf("TID=%d", ev.TID)), source, "event", 0)
	case events.NetConnect:
		m.record(CatNetwork, ev.PID, name, ev.Op, ev.Remote, "SUCCESS", stack("Local="+ev.Local), source, "event", 0)
	case events.DNSQuery:
		m.record(CatNetwork, ev.PID, name, "DNS "+ev.Op, ev.Path, "SUCCESS", stack(fmt.Sprintf("TID=%d", ev.TID)), source, "event", 0)
	}
}

// Pause halts event capture while preserving buffered events for forensic analysis.
func (m *Monitor) Pause() {
	m.mu.Lock()
	if !m.capturing {
		m.mu.Unlock()
		return
	}
	cancel := m.cancelFn
	m.capturing = false
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	m.wg.Wait()
}

func (m *Monitor) IsCapturing() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.capturing
}

func (m *Monitor) Clear() {
	m.mu.Lock()
	clear(m.events)
	m.events = m.events[:0]
	m.revision.Add(1)
	m.mu.Unlock()
}

func (m *Monitor) SetFilter(cfg FilterConfig) {
	m.mu.Lock()
	m.filter = cfg
	m.revision.Add(1)
	m.mu.Unlock()
}

func (m *Monitor) GetFilter() FilterConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.filter
}

func (m *Monitor) Emit(cat Category, pid uint32, procName, op, path, result, detail string) {
	m.record(cat, pid, procName, op, path, result, detail, "event", "observed", 0)
}

func (m *Monitor) record(cat Category, pid uint32, procName, op, path, result, detail, source, measurement string, interval int) {
	if pid == 0 {
		procName = ""
	}
	id := m.seq.Add(1)
	ev := Event{
		Seq: id, PIDKnown: pid != 0, Source: source, Measurement: measurement, IntervalMs: interval,
		Timestamp:   time.Now(),
		Category:    cat,
		ProcessName: procName,
		PID:         pid,
		Operation:   op,
		Path:        path,
		Result:      result,
		Detail:      detail,
	}

	m.mu.Lock()
	m.events = append(m.events, ev)
	m.revision.Add(1)
	if len(m.events) > m.maxEvents {
		// Drop oldest 15% in one slice shift to keep memory allocation O(1) amortized
		drop := m.maxEvents / 7
		copy(m.events, m.events[drop:])
		clear(m.events[len(m.events)-drop:])
		m.events = m.events[:len(m.events)-drop]
	}
	m.mu.Unlock()
}

func (m *Monitor) Revision() uint64 { return m.revision.Load() }

func (m *Monitor) Buffered() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.events)
}

// Query returns events matching the active FilterConfig (newest last, capped at limit).
func (m *Monitor) Query(limit int) (matched []Event, totalBuffered int) {
	m.mu.RLock()
	totalBuffered = len(m.events)
	flt := m.filter
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	matched = make([]Event, 0, min(limit, totalBuffered))
	for i := len(m.events) - 1; i >= 0 && len(matched) < limit; i-- {
		if MatchesFilter(m.events[i], flt) {
			matched = append(matched, m.events[i])
		}
	}
	m.mu.RUnlock()

	// Reverse back into chronological order (oldest -> newest)
	slices.Reverse(matched)
	return matched, totalBuffered
}

// Summarize aggregates captured events by (PID, ProcessName) for Activity Summary inspection.
func (m *Monitor) Summarize() []ProcessActivitySummary {
	m.mu.RLock()
	byKey := make(map[string]*ProcessActivitySummary)
	for _, ev := range m.events {
		if !ev.PIDKnown {
			continue
		}
		key := fmt.Sprintf("%d|%s", ev.PID, ev.ProcessName)
		s, ok := byKey[key]
		if !ok {
			s = &ProcessActivitySummary{PID: ev.PID, ProcessName: ev.ProcessName}
			byKey[key] = s
		}
		s.TotalEvents++
		switch ev.Category {
		case CatProcess:
			s.ProcessEvents++
		case CatFileSystem:
			s.FileEvents++
		case CatRegistry:
			s.RegistryEvents++
		case CatNetwork:
			s.NetworkEvents++
		}
	}
	m.mu.RUnlock()

	out := make([]ProcessActivitySummary, 0, len(byKey))
	for _, s := range byKey {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].TotalEvents > out[j].TotalEvents
	})
	return out
}

func (m *Monitor) seedBaselines(ctx context.Context) {
	procs, err := m.prov.ListProcesses(ctx)
	if err == nil {
		pm := make(map[uint32]hal.ProcessSnapshot, len(procs))
		for _, p := range procs {
			pm[p.PID] = p
		}
		m.prevProcs = pm
	}
	ports, err := m.prov.ListPorts(ctx)
	if err == nil {
		nm := make(map[string]hal.PortBinding, len(ports))
		for _, pb := range ports {
			nm[portKey(pb)] = pb
		}
		m.prevPorts = nm
	}
}

func (m *Monitor) pollProcessesAndNetwork(ctx context.Context) {
	sample := func(cat Category, pid uint32, name, op, path, result, detail string) {
		source := "process"
		measurement := "snapshot-delta"
		if cat == CatNetwork {
			source = "socket"
		}
		if cat == CatFileSystem {
			source = "process-io"
			measurement = "counter-delta"
		}
		m.record(cat, pid, name, op, path, result, detail, source, measurement, 650)
	}
	// 1. Process Create / Exit / Heavy I/O Bursts
	if procs, err := m.prov.ListProcesses(ctx); err == nil {
		currMap := make(map[uint32]hal.ProcessSnapshot, len(procs))
		for _, p := range procs {
			currMap[p.PID] = p
			prev, existed := m.prevProcs[p.PID]
			if existed && !p.StartTime.Equal(prev.StartTime) {
				existed = false
			}
			if !existed && m.prevProcs != nil {
				path := p.ExePath
				if path == "" {
					path = p.Name
				}
				if !m.native.Load() {
					sample(CatProcess, p.PID, p.Name, "Process Create", path, "SUCCESS",
						fmt.Sprintf("Parent PID=%d, User=%s, Threads=%d", p.PPID, p.Username, p.ThreadCount))
				}
			} else if existed {
				// Attribute significant Disk I/O bursts (>128 KiB delta) to exact PID
				if p.IOReadBytes > prev.IOReadBytes && (p.IOReadBytes-prev.IOReadBytes) >= 128*1024 {
					deltaKB := (p.IOReadBytes - prev.IOReadBytes) / 1024
					sample(CatFileSystem, p.PID, p.Name, "I/O Read", "", "DELTA",
						fmt.Sprintf("Read +%d KiB (Total %d MiB)", deltaKB, p.IOReadBytes/(1024*1024)))
				}
				if p.IOWriteBytes > prev.IOWriteBytes && (p.IOWriteBytes-prev.IOWriteBytes) >= 64*1024 {
					deltaKB := (p.IOWriteBytes - prev.IOWriteBytes) / 1024
					sample(CatFileSystem, p.PID, p.Name, "I/O Write", "", "DELTA",
						fmt.Sprintf("Wrote +%d KiB (Total %d MiB)", deltaKB, p.IOWriteBytes/(1024*1024)))
				}
			}
		}
		for oldPID, oldP := range m.prevProcs {
			if _, stillAlive := currMap[oldPID]; !stillAlive {
				path := oldP.ExePath
				if path == "" {
					path = oldP.Name
				}
				if !m.native.Load() {
					sample(CatProcess, oldPID, oldP.Name, "Process Exit", path, "EXIT",
						fmt.Sprintf("Last WorkingSet=%d MiB", oldP.WorkingSetBytes/(1024*1024)))
				}
			}
		}
		m.prevProcs = currMap
	}

	// 2. Network Connection & Socket State Deltas
	if ports, err := m.prov.ListPorts(ctx); err == nil {
		currPorts := make(map[string]hal.PortBinding, len(ports))
		for _, pb := range ports {
			k := portKey(pb)
			currPorts[k] = pb
			if m.prevPorts != nil {
				if prev, existed := m.prevPorts[k]; !existed {
					op := "TCP Connect"
					if pb.State == "LISTEN" {
						if strings.HasPrefix(pb.Protocol, "udp") {
							op = "UDP Bind"
						} else {
							op = "TCP Listen"
						}
					}
					endpoint := fmt.Sprintf("%s:%d", pb.LocalIP, pb.LocalPort)
					if pb.RemotePort > 0 {
						endpoint = fmt.Sprintf("%s:%d -> %s:%d", pb.LocalIP, pb.LocalPort, pb.RemoteIP, pb.RemotePort)
					}
					sample(CatNetwork, pb.PID, pb.Process, op, endpoint, pb.State, strings.ToUpper(pb.Protocol))
				} else if prev.State != pb.State {
					endpoint := fmt.Sprintf("%s:%d -> %s:%d", pb.LocalIP, pb.LocalPort, pb.RemoteIP, pb.RemotePort)
					sample(CatNetwork, pb.PID, pb.Process, "TCP StateChange", endpoint, pb.State,
						fmt.Sprintf("%s -> %s", prev.State, pb.State))
				}
			}
		}
		for k, oldPB := range m.prevPorts {
			if _, stillOpen := currPorts[k]; !stillOpen && oldPB.RemotePort > 0 {
				endpoint := fmt.Sprintf("%s:%d -> %s:%d", oldPB.LocalIP, oldPB.LocalPort, oldPB.RemoteIP, oldPB.RemotePort)
				sample(CatNetwork, oldPB.PID, oldPB.Process, "TCP Disconnect", endpoint, "CLOSED", strings.ToUpper(oldPB.Protocol))
			}
		}
		m.prevPorts = currPorts
	}
}

func portKey(pb hal.PortBinding) string {
	return fmt.Sprintf("%s|%s:%d|%s:%d|%d", pb.Protocol, pb.LocalIP, pb.LocalPort, pb.RemoteIP, pb.RemotePort, pb.PID)
}

// MatchesFilter evaluates category pills, quick text search, and Procmon Include/Exclude rules.
func MatchesFilter(ev Event, cfg FilterConfig) bool {
	switch ev.Category {
	case CatProcess:
		if !cfg.ShowProcess {
			return false
		}
	case CatFileSystem:
		if !cfg.ShowFileSystem {
			return false
		}
	case CatRegistry:
		if !cfg.ShowRegistry {
			return false
		}
	case CatNetwork:
		if !cfg.ShowNetwork {
			return false
		}
	}

	if q := strings.ToLower(strings.TrimSpace(cfg.QuickSearch)); q != "" {
		pidStr := strconv.FormatUint(uint64(ev.PID), 10)
		if !strings.Contains(strings.ToLower(ev.ProcessName), q) &&
			!strings.Contains(pidStr, q) &&
			!strings.Contains(strings.ToLower(ev.Operation), q) &&
			!strings.Contains(strings.ToLower(ev.Path), q) &&
			!strings.Contains(strings.ToLower(ev.Detail), q) {
			return false
		}
	}

	if len(cfg.Rules) == 0 {
		return true
	}

	hasIncludeRule := false
	matchedInclude := false

	for _, r := range cfg.Rules {
		act := strings.ToLower(strings.TrimSpace(r.Action))
		hit := evalSingleRule(ev, r)
		if act == "exclude" && hit {
			return false
		}
		if act == "include" {
			hasIncludeRule = true
			if hit {
				matchedInclude = true
			}
		}
	}

	if hasIncludeRule {
		return matchedInclude
	}
	return true
}

func evalSingleRule(ev Event, r FilterRule) bool {
	var target string
	switch strings.ToLower(strings.TrimSpace(r.Field)) {
	case "process", "process_name":
		target = ev.ProcessName
	case "pid":
		if !ev.PIDKnown {
			return false
		}
		target = strconv.FormatUint(uint64(ev.PID), 10)
	case "category":
		target = string(ev.Category)
	case "operation":
		target = ev.Operation
	case "path":
		target = ev.Path
	case "result":
		target = ev.Result
	case "detail":
		target = ev.Detail
	default:
		target = ev.Path
	}

	tLow := strings.ToLower(target)
	vLow := strings.ToLower(strings.TrimSpace(r.Value))

	switch strings.ToLower(strings.TrimSpace(r.Relation)) {
	case "is", "equals":
		return tLow == vLow
	case "is_not", "not_equals":
		return tLow != vLow
	case "not_contains":
		return !strings.Contains(tLow, vLow)
	case "begins_with", "starts_with":
		return strings.HasPrefix(tLow, vLow)
	case "ends_with":
		return strings.HasSuffix(tLow, vLow)
	default: // "contains"
		return strings.Contains(tLow, vLow)
	}
}
