package core

import (
	"context"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/storage"
)

// SortField defines process sorting modes across CLI and GUI views.
type SortField string

const (
	SortByCPU    SortField = "cpu"
	SortByMemory SortField = "mem"
	SortByIO     SortField = "io"
	SortByPID    SortField = "pid"
	SortByName   SortField = "name"
)

// ProcessTreeNode models parent-child process relationships for the Process Tree view.
type ProcessTreeNode struct {
	Process         hal.ProcessSnapshot `json:"process"`
	SubtreeCPU      float64             `json:"subtree_cpu_percent"`
	SubtreeMemBytes uint64              `json:"subtree_mem_bytes"`
	Children        []*ProcessTreeNode  `json:"children,omitempty"`
}

// AppGroup aggregates multiple processes belonging to the same logical application.
type AppGroup struct {
	AppName         string                `json:"app_name"`
	ProcessCount    int                   `json:"process_count"`
	ThreadCount     uint32                `json:"thread_count"`
	TotalCPUPercent float64               `json:"total_cpu_percent"`
	TotalMemBytes   uint64                `json:"total_mem_bytes"`
	TotalIOBPS      float64               `json:"total_io_bps"`
	EcoProcessCount int                   `json:"eco_process_count"`
	HasForeground   bool                  `json:"has_foreground"`
	Processes       []hal.ProcessSnapshot `json:"processes"`
}

// WorkspaceSnapshot holds a synchronized system + process frame ready for GUI, CLI, or Governor.
type WorkspaceSnapshot struct {
	System    *hal.SystemSample     `json:"system"`
	Processes []hal.ProcessSnapshot `json:"processes"`
	Tree      []*ProcessTreeNode    `json:"tree,omitempty"`
	Apps      []AppGroup            `json:"apps"`

	treeOnce sync.Once
}

// EnsureTree lazily builds the process tree; most consumers (governor, GUI stream) never need it.
func (w *WorkspaceSnapshot) EnsureTree() []*ProcessTreeNode {
	w.treeOnce.Do(func() {
		if w.Tree == nil {
			w.Tree = BuildProcessTree(w.Processes)
		}
	})
	return w.Tree
}

type procPrevCounters struct {
	start   time.Time
	cpuNs   uint64
	ioRead  uint64
	ioWrite uint64
	at      time.Time
}

// Sampler drives delta calculations (CPU %, disk I/O rates), process tree construction,
// app grouping, in-memory ring-buffering, and optional SQLite spike persistence.
type Sampler struct {
	provider hal.Provider
	store    *storage.Store

	mu          sync.RWMutex
	prevProcs   map[uint32]procPrevCounters
	scratch     map[uint32]procPrevCounters
	ring        []*hal.SystemSample
	ringCap     int
	ringNext    int
	lastSnap    *WorkspaceSnapshot
	lastPersist time.Time
}

// persistInterval throttles SQLite history writes; spikes (>=60% CPU) are always persisted.
const persistInterval = 3 * time.Second

func NewSampler(provider hal.Provider, store *storage.Store, ringCapacity int) *Sampler {
	if ringCapacity <= 0 {
		ringCapacity = 300
	}
	return &Sampler{
		provider:  provider,
		store:     store,
		prevProcs: make(map[uint32]procPrevCounters),
		ringCap:   ringCapacity,
	}
}

func (s *Sampler) Provider() hal.Provider {
	return s.provider
}

func (s *Sampler) Store() *storage.Store {
	return s.store
}

// Collect captures a fresh WorkspaceSnapshot, computes per-process CPU% and I/O rates,
// builds process trees & app groups, updates the ring buffer, and persists top offenders.
func (s *Sampler) Collect(ctx context.Context) (*WorkspaceSnapshot, error) {
	sys, err := s.provider.SampleSystem(ctx)
	if err != nil {
		return nil, err
	}
	procs, err := s.provider.ListProcesses(ctx)
	if err != nil {
		return nil, err
	}

	now := sys.Timestamp
	numLogical := len(sys.Cores)
	if numLogical <= 0 {
		numLogical = runtime.NumCPU()
	}

	s.mu.Lock()
	nextPrev := s.scratch
	if nextPrev == nil {
		nextPrev = make(map[uint32]procPrevCounters, len(procs))
	} else {
		clear(nextPrev)
	}
	for i := range procs {
		p := &procs[i]
		totalCPUNs := p.CPUTimeUserNs + p.CPUTimeKernelNs
		if prev, ok := s.prevProcs[p.PID]; ok && prev.start.Equal(p.StartTime) {
			dt := now.Sub(prev.at)
			dtNs := float64(dt.Nanoseconds())
			dtSec := dt.Seconds()
			if dtNs > 1_000_000 && totalCPUNs >= prev.cpuNs {
				dCPU := float64(totalCPUNs - prev.cpuNs)
				pct := (dCPU / (dtNs * float64(numLogical))) * 100.0
				if pct > 100.0 {
					pct = 100.0
				}
				p.CPUPercent = pct
			}
			if dtSec > 0.05 {
				if p.IOReadBytes >= prev.ioRead {
					p.IOReadPerSec = float64(p.IOReadBytes-prev.ioRead) / dtSec
				}
				if p.IOWriteBytes >= prev.ioWrite {
					p.IOWritePerSec = float64(p.IOWriteBytes-prev.ioWrite) / dtSec
				}
			}
		}
		nextPrev[p.PID] = procPrevCounters{
			start:   p.StartTime,
			cpuNs:   totalCPUNs,
			ioRead:  p.IOReadBytes,
			ioWrite: p.IOWriteBytes,
			at:      now,
		}
	}
	s.scratch, s.prevProcs = s.prevProcs, nextPrev

	if len(s.ring) < s.ringCap {
		s.ring = append(s.ring, sys)
	} else {
		s.ring[s.ringNext] = sys
		s.ringNext = (s.ringNext + 1) % s.ringCap
	}
	s.mu.Unlock()

	SortProcesses(procs, SortByCPU)
	apps := groupProcesses(procs, true)

	ws := &WorkspaceSnapshot{
		System:    sys,
		Processes: procs,
		Apps:      apps,
	}

	s.mu.Lock()
	s.lastSnap = ws
	doPersist := s.store != nil && (now.Sub(s.lastPersist) >= persistInterval || sys.CPUTotalPercent >= 60)
	if doPersist {
		s.lastPersist = now
	}
	s.mu.Unlock()

	if doPersist {
		topN := 12
		if len(procs) < topN {
			topN = len(procs)
		}
		_ = s.store.RecordSample(ctx, sys, procs[:topN])
	}

	return ws, nil
}

// CollectPrimed performs two quick back-to-back samples when no prior baseline exists
// so one-shot CLI invocations (`otop list`) report live non-zero CPU percentages immediately.
func (s *Sampler) CollectPrimed(ctx context.Context, warmupDelay time.Duration) (*WorkspaceSnapshot, error) {
	s.mu.RLock()
	primed := len(s.prevProcs) > 0
	s.mu.RUnlock()

	if !primed {
		if _, err := s.Collect(ctx); err != nil {
			return nil, err
		}
		if warmupDelay <= 0 {
			warmupDelay = 180 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(warmupDelay):
		}
	}
	return s.Collect(ctx)
}

func (s *Sampler) Latest() *WorkspaceSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastSnap
}

func (s *Sampler) RecentHistory() []*hal.SystemSample {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make([]*hal.SystemSample, len(s.ring))
	n := copy(cp, s.ring[s.ringNext:])
	copy(cp[n:], s.ring[:s.ringNext])
	return cp
}

// SortProcesses orders a slice of ProcessSnapshot in-place according to field.
func SortProcesses(procs []hal.ProcessSnapshot, field SortField) {
	sort.Slice(procs, func(i, j int) bool {
		a, b := &procs[i], &procs[j]
		switch field {
		case SortByMemory:
			if a.WorkingSetBytes != b.WorkingSetBytes {
				return a.WorkingSetBytes > b.WorkingSetBytes
			}
			return a.CPUPercent > b.CPUPercent
		case SortByIO:
			aio := a.IOReadPerSec + a.IOWritePerSec
			bio := b.IOReadPerSec + b.IOWritePerSec
			if aio != bio {
				return aio > bio
			}
			return a.CPUPercent > b.CPUPercent
		case SortByPID:
			return a.PID < b.PID
		case SortByName:
			an, bn := strings.ToLower(a.Name), strings.ToLower(b.Name)
			if an != bn {
				return an < bn
			}
			return a.PID < b.PID
		default: // SortByCPU
			if a.CPUPercent != b.CPUPercent {
				return a.CPUPercent > b.CPUPercent
			}
			return a.WorkingSetBytes > b.WorkingSetBytes
		}
	})
}

// FilterProcesses filters processes by substring match on name, app name, PID, or command line.
func FilterProcesses(procs []hal.ProcessSnapshot, query string) []hal.ProcessSnapshot {
	q := strings.TrimSpace(strings.ToLower(query))
	if q == "" {
		return procs
	}
	out := make([]hal.ProcessSnapshot, 0, len(procs))
	for _, p := range procs {
		if strings.Contains(strings.ToLower(p.Name), q) ||
			strings.Contains(strings.ToLower(p.AppName), q) ||
			strings.Contains(strings.ToLower(p.CommandLine), q) ||
			strings.Contains(strings.ToLower(p.Username), q) {
			out = append(out, p)
		}
	}
	return out
}

// BuildProcessTree organizes flat processes into parent-child trees with rolled-up CPU & RAM totals.
func BuildProcessTree(procs []hal.ProcessSnapshot) []*ProcessTreeNode {
	nodes := make(map[uint32]*ProcessTreeNode, len(procs))
	for _, p := range procs {
		nodes[p.PID] = &ProcessTreeNode{Process: p}
	}

	var roots []*ProcessTreeNode
	for _, p := range procs {
		node := nodes[p.PID]
		parent, hasParent := nodes[p.PPID]
		if !hasParent || p.PID == p.PPID || p.PID == 0 {
			roots = append(roots, node)
		} else {
			parent.Children = append(parent.Children, node)
		}
	}

	visited := make(map[uint32]bool, len(procs))
	var rollup func(n *ProcessTreeNode) (float64, uint64)
	rollup = func(n *ProcessTreeNode) (float64, uint64) {
		if visited[n.Process.PID] {
			return 0, 0 // Cycle guard against recycled PIDs
		}
		visited[n.Process.PID] = true
		cpuSum := n.Process.CPUPercent
		memSum := n.Process.WorkingSetBytes
		for _, ch := range n.Children {
			cCPU, cMem := rollup(ch)
			cpuSum += cCPU
			memSum += cMem
		}
		sort.Slice(n.Children, func(i, j int) bool {
			return n.Children[i].SubtreeCPU > n.Children[j].SubtreeCPU
		})
		n.SubtreeCPU = cpuSum
		n.SubtreeMemBytes = memSum
		return cpuSum, memSum
	}

	for _, r := range roots {
		rollup(r)
	}
	sort.Slice(roots, func(i, j int) bool {
		if roots[i].SubtreeCPU != roots[j].SubtreeCPU {
			return roots[i].SubtreeCPU > roots[j].SubtreeCPU
		}
		return roots[i].SubtreeMemBytes > roots[j].SubtreeMemBytes
	})
	return roots
}

// GroupByApp aggregates processes into logical application workspaces.
func GroupByApp(procs []hal.ProcessSnapshot) []AppGroup {
	return groupProcesses(procs, false)
}

// Count first so all groups share one allocation for their disjoint slices.
// Collect has already sorted the input by CPU, including its memory tie-breaker.
func groupProcesses(procs []hal.ProcessSnapshot, sorted bool) []AppGroup {
	index := make(map[string]int, len(procs)/4)
	out := make([]AppGroup, 0, len(procs)/4)
	key := func(p *hal.ProcessSnapshot) string {
		if p.AppName != "" {
			return p.AppName
		}
		return p.Name
	}
	for i := range procs {
		p := &procs[i]
		name := key(p)
		n, ok := index[name]
		if !ok {
			n = len(out)
			index[name] = n
			out = append(out, AppGroup{AppName: name})
		}
		g := &out[n]
		g.ProcessCount++
		g.ThreadCount += p.ThreadCount
		g.TotalCPUPercent += p.CPUPercent
		g.TotalMemBytes += p.WorkingSetBytes
		g.TotalIOBPS += p.IOReadPerSec + p.IOWritePerSec
		if p.IsEcoMode {
			g.EcoProcessCount++
		}
		g.HasForeground = g.HasForeground || p.IsForeground
	}
	pool := make([]hal.ProcessSnapshot, len(procs))
	for i := range out {
		g := &out[i]
		g.Processes = pool[:0:g.ProcessCount]
		pool = pool[g.ProcessCount:]
	}
	for i := range procs {
		p := &procs[i]
		g := &out[index[key(p)]]
		g.Processes = append(g.Processes, *p)
	}
	if !sorted {
		for i := range out {
			if len(out[i].Processes) > 1 {
				SortProcesses(out[i].Processes, SortByCPU)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TotalCPUPercent != out[j].TotalCPUPercent {
			return out[i].TotalCPUPercent > out[j].TotalCPUPercent
		}
		return out[i].TotalMemBytes > out[j].TotalMemBytes
	})
	return out
}
