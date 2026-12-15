package policy

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/portable"
)

// ActionKind enumerates all enforceable (or dry-run simulated) governor interventions.
type ActionKind string

const (
	ActionSetPriority   ActionKind = "set_priority"
	ActionSetEcoMode    ActionKind = "set_eco_mode"
	ActionSetCPUCap     ActionKind = "set_cpu_cap"
	ActionClearCPUCap   ActionKind = "clear_cpu_cap"
	ActionSetAffinity   ActionKind = "set_affinity"
	ActionSuspend       ActionKind = "suspend"
	ActionResume        ActionKind = "resume"
	ActionTrimMemory    ActionKind = "trim_working_set"
	ActionTerminate     ActionKind = "block_terminate"
	ActionRestoreNormal ActionKind = "restore_normal"
)

// Decision represents a single concrete action emitted by the Governor policy evaluator.
type Decision struct {
	Timestamp    time.Time         `json:"timestamp"`
	Category     string            `json:"category"` // cpu_ladder, rescue_core, memory_guard, app_budget, block, foreground_boost
	PID          uint32            `json:"pid"`
	ProcessName  string            `json:"process_name"`
	AppName      string            `json:"app_name"`
	Action       ActionKind        `json:"action"`
	Priority     hal.PriorityClass `json:"priority,omitempty"`
	EcoEnabled   bool              `json:"eco_enabled,omitempty"`
	CPUCapPct    float64           `json:"cpu_cap_pct,omitempty"`
	AffinityMask uint64            `json:"affinity_mask,omitempty"`
	Reason       string            `json:"reason"`
}

// ManagedProcessState tracks ongoing governor escalation for an active PID.
type ManagedProcessState struct {
	PID             uint32    `json:"pid"`
	Name            string    `json:"name"`
	AppName         string    `json:"app_name"`
	HighSince       time.Time `json:"high_since"`
	LowSince        time.Time `json:"low_since"`
	PeakCPUPercent  float64   `json:"peak_cpu_percent"`
	LadderStage     int       `json:"ladder_stage"` // -1 = untouched, 0..N-1 = active stage
	LastEscalatedAt time.Time `json:"last_escalated_at"`
	ActiveCPUCap    float64   `json:"active_cpu_cap,omitempty"`
	ActiveEco       bool      `json:"active_eco,omitempty"`
	Budget          bool      `json:"budget,omitempty"`
	RescuePinned    bool      `json:"rescue_pinned,omitempty"`
}

// RescueStatus exposes real-time Rescue Core engagement for GUI status bars & CLI telemetry.
type RescueStatus struct {
	Engaged              bool      `json:"engaged"`
	EngagedSince         time.Time `json:"engaged_since,omitempty"`
	BelowThresholdSince  time.Time `json:"below_threshold_since,omitempty"`
	ReservedCoreMask     uint64    `json:"reserved_core_mask,omitempty"`
	BackgroundCoreMask   uint64    `json:"background_core_mask,omitempty"`
	ReservedCoreIndices  []int     `json:"reserved_core_indices,omitempty"`
	ConstrainedProcesses int       `json:"constrained_processes"`
}

// Evaluator holds pure stateful rule evaluation across consecutive WorkspaceSnapshots.
type Evaluator struct {
	cfg           portable.Config
	managed       map[uint32]*ManagedProcessState
	lastMemTrimAt map[uint32]time.Time
	blockedSeen   map[uint32]time.Time
	rescue        RescueStatus
}

func NewEvaluator(cfg portable.Config) *Evaluator {
	return &Evaluator{
		cfg:           cfg,
		managed:       make(map[uint32]*ManagedProcessState),
		lastMemTrimAt: make(map[uint32]time.Time),
		blockedSeen:   make(map[uint32]time.Time),
	}
}

func (e *Evaluator) Forget(pid uint32) {
	delete(e.managed, pid)
	delete(e.lastMemTrimAt, pid)
	delete(e.blockedSeen, pid)
}

func (e *Evaluator) UpdateConfig(cfg portable.Config) {
	*e = *NewEvaluator(cfg)
}

func (e *Evaluator) Config() portable.Config {
	return e.cfg
}

func (e *Evaluator) RescueState() RescueStatus {
	return e.rescue
}

func (e *Evaluator) ActiveManaged() []ManagedProcessState {
	out := make([]ManagedProcessState, 0, len(e.managed))
	for _, st := range e.managed {
		if st.LadderStage >= 0 || st.RescuePinned || st.ActiveCPUCap > 0 || st.ActiveEco {
			out = append(out, *st)
		}
	}
	return out
}

// Evaluate inspects a fresh WorkspaceSnapshot and emits all policy decisions for this tick.
func (e *Evaluator) Evaluate(ws *core.WorkspaceSnapshot) []Decision {
	if ws == nil || ws.System == nil || !e.cfg.Governor.Enabled {
		return nil
	}
	now := ws.System.Timestamp
	if now.IsZero() {
		now = time.Now()
	}

	exemptSet := buildLowerSet(e.cfg.Governor.ExemptApps)
	shieldSet := buildLowerSet(e.cfg.Rescue.ShieldedProcesses)
	fgPID := ws.System.ForegroundPID

	alive := make(map[uint32]bool, len(ws.Processes))
	var decisions []Decision

	// 1. Process Blocking (BlockedProcesses rules)
	for _, p := range ws.Processes {
		alive[p.PID] = true
		if p.IsProtected || p.PID <= 4 {
			continue
		}
		if matchesAnyPattern(p, e.cfg.Governor.BlockedProcesses) {
			if last, seen := e.blockedSeen[p.PID]; !seen || now.Sub(last) >= 5*time.Second {
				e.blockedSeen[p.PID] = now
				decisions = append(decisions, Decision{
					Timestamp:   now,
					Category:    "block",
					PID:         p.PID,
					ProcessName: p.Name,
					AppName:     p.AppName,
					Action:      ActionTerminate,
					Reason:      fmt.Sprintf("Matched blocked_processes policy (%s)", p.Name),
				})
			}
		}
	}

	// Prune exited PIDs from internal maps
	for pid := range e.managed {
		if !alive[pid] {
			delete(e.managed, pid)
		}
	}
	for pid := range e.lastMemTrimAt {
		if !alive[pid] {
			delete(e.lastMemTrimAt, pid)
		}
	}
	for pid := range e.blockedSeen {
		if !alive[pid] {
			delete(e.blockedSeen, pid)
		}
	}

	// 2. Immediate Foreground Un-throttle + Sustained CPU Escalation Ladder
	decisions = append(decisions, e.evaluateCPULadder(now, ws, fgPID, exemptSet)...)

	// 3. Rescue Core Protection (CPU saturation core reclamation)
	decisions = append(decisions, e.evaluateRescueCore(now, ws, fgPID, exemptSet, shieldSet)...)

	// 4. Memory Guard (System RAM pressure working-set relief)
	decisions = append(decisions, e.evaluateMemoryGuard(now, ws, fgPID, exemptSet)...)

	// 5. Per-App Shared Resource Budgets
	decisions = append(decisions, e.evaluateAppBudgets(now, ws, fgPID, exemptSet)...)

	return decisions
}

func (e *Evaluator) evaluateCPULadder(
	now time.Time,
	ws *core.WorkspaceSnapshot,
	fgPID uint32,
	exempt map[string]bool,
) []Decision {
	var out []Decision
	gov := e.cfg.Governor
	sustainedDur := time.Duration(maxInt(gov.SustainedSeconds, 2)) * time.Second
	perProcessHighThreshold := gov.HighCPUPercent / 2.5 // Individual runaway process threshold (e.g. ~34% total system CPU)
	if perProcessHighThreshold < 15.0 {
		perProcessHighThreshold = 15.0
	}

	systemContended := ws.System.CPUTotalPercent >= gov.HighCPUPercent

	for _, p := range ws.Processes {
		if p.IsProtected || p.PID <= 4 {
			continue
		}
		isFG := gov.ProtectForeground && (p.IsForeground || (fgPID != 0 && p.PID == fgPID))
		isExempt := isProcessExempt(p, exempt)

		st, exists := e.managed[p.PID]

		// If a previously throttled process enters the foreground or becomes exempt, restore immediately!
		if (isFG || isExempt) && exists && (st.LadderStage >= 0 || st.ActiveEco || st.ActiveCPUCap > 0 || st.RescuePinned) {
			st.RescuePinned = false
			st.Budget = false
			st.LadderStage = -1
			st.HighSince = time.Time{}
			st.LowSince = time.Time{}
			st.ActiveCPUCap = 0
			st.ActiveEco = false
			out = append(out, Decision{
				Timestamp:   now,
				Category:    "foreground_boost",
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				Action:      ActionRestoreNormal,
				Priority:    hal.PriorityNormal,
				Reason:      "Process entered foreground or exemption list; restored full scheduling priority",
			})
			continue
		}

		if isFG || isExempt {
			continue
		}

		isHeavy := p.CPUPercent >= perProcessHighThreshold || (systemContended && p.CPUPercent >= 10.0)
		if isHeavy {
			if !exists {
				st = &ManagedProcessState{
					PID:            p.PID,
					Name:           p.Name,
					AppName:        p.AppName,
					HighSince:      now,
					PeakCPUPercent: p.CPUPercent,
					LadderStage:    -1,
				}
				e.managed[p.PID] = st
			}
			if st.HighSince.IsZero() {
				st.HighSince = now
			}
			st.LowSince = time.Time{}
			if p.CPUPercent > st.PeakCPUPercent {
				st.PeakCPUPercent = p.CPUPercent
			}

			// Step up ladder if sustained duration has elapsed and cooldown between stages passed
			if len(gov.Ladder) > 0 && now.Sub(st.HighSince) >= sustainedDur {
				nextStage := st.LadderStage + 1
				if nextStage < len(gov.Ladder) && (st.LastEscalatedAt.IsZero() || now.Sub(st.LastEscalatedAt) >= sustainedDur) {
					stageRule := gov.Ladder[nextStage]
					if dec, ok := buildLadderDecision(now, p, st, nextStage, stageRule); ok {
						st.LadderStage = nextStage
						st.LastEscalatedAt = now
						out = append(out, dec)
					}
				}
			}
		} else if exists && st.LadderStage >= 0 {
			// Recovery check: if CPU stays low (< 5%) for 2x sustained window, restore process cleanly.
			if p.CPUPercent < 5.0 {
				if st.LowSince.IsZero() {
					st.LowSince = now
				} else if now.Sub(st.LowSince) >= 2*sustainedDur {
					st.LadderStage = -1
					st.HighSince = time.Time{}
					st.LowSince = time.Time{}
					st.ActiveCPUCap = 0
					st.ActiveEco = false
					out = append(out, Decision{
						Timestamp:   now,
						Category:    "cpu_ladder",
						PID:         p.PID,
						ProcessName: p.Name,
						AppName:     p.AppName,
						Action:      ActionRestoreNormal,
						Priority:    hal.PriorityNormal,
						Reason:      "Background CPU load subsided; released ladder restrictions",
					})
				}
			} else {
				st.LowSince = time.Time{}
			}
		} else if exists {
			st.HighSince = time.Time{}
		}
	}
	return out
}

func buildLadderDecision(
	now time.Time,
	p hal.ProcessSnapshot,
	st *ManagedProcessState,
	stageIdx int,
	rule portable.EscalationStage,
) (Decision, bool) {
	base := Decision{
		Timestamp:   now,
		Category:    "cpu_ladder",
		PID:         p.PID,
		ProcessName: p.Name,
		AppName:     p.AppName,
	}

	switch strings.ToLower(rule.Action) {
	case "priority":
		prio := hal.PriorityClass(strings.ToLower(rule.Priority))
		if prio == "" {
			prio = hal.PriorityBelowNormal
		}
		base.Action = ActionSetPriority
		base.Priority = prio
		base.Reason = fmt.Sprintf("Ladder stage %d: sustained CPU %.1f%% -> priority=%s", stageIdx+1, p.CPUPercent, prio)
		return base, true

	case "eco_qos", "eco":
		st.ActiveEco = true
		base.Action = ActionSetEcoMode
		base.EcoEnabled = true
		base.Reason = fmt.Sprintf("Ladder stage %d: sustained CPU %.1f%% -> engaged Efficiency Mode (EcoQoS / E-Core)", stageIdx+1, p.CPUPercent)
		return base, true

	case "cpu_cap":
		capPct := rule.CPUCapPercent
		if capPct <= 0 {
			capPct = 25.0
		}
		st.ActiveCPUCap = capPct
		base.Action = ActionSetCPUCap
		base.CPUCapPct = capPct
		base.Reason = fmt.Sprintf("Ladder stage %d: sustained CPU %.1f%% -> hard CPU cap %.1f%%", stageIdx+1, p.CPUPercent, capPct)
		return base, true

	case "cpu_cap_relative":
		rel := rule.CPUCapRelative
		if rel <= 0 || rel >= 1.0 {
			rel = 0.5
		}
		ref := st.PeakCPUPercent
		if ref < 20.0 {
			ref = 40.0
		}
		capPct := ref * rel
		if capPct < 5.0 {
			capPct = 5.0
		}
		if capPct > 90.0 {
			capPct = 90.0
		}
		st.ActiveCPUCap = capPct
		base.Action = ActionSetCPUCap
		base.CPUCapPct = capPct
		base.Reason = fmt.Sprintf("Ladder stage %d: sustained CPU %.1f%% (peak %.1f%%) -> relative cap %.1f%%", stageIdx+1, p.CPUPercent, st.PeakCPUPercent, capPct)
		return base, true

	case "suspend":
		base.Action = ActionSuspend
		base.Reason = fmt.Sprintf("Ladder stage %d: sustained runaway CPU %.1f%% -> suspended process", stageIdx+1, p.CPUPercent)
		return base, true
	}
	return Decision{}, false
}

func (e *Evaluator) evaluateRescueCore(
	now time.Time,
	ws *core.WorkspaceSnapshot,
	fgPID uint32,
	exempt map[string]bool,
	shielded map[string]bool,
) []Decision {
	rc := e.cfg.Rescue
	if !rc.Enabled || len(ws.System.Cores) < 2 {
		return nil
	}

	var out []Decision
	numCores := len(ws.System.Cores)
	if numCores > 63 {
		numCores = 63
	}
	allMask := (uint64(1) << uint(numCores)) - 1
	reservedIndices, reservedMask, bgMask := selectRescueCores(ws.System.Cores, rc.ReservedCores, allMask)

	if !e.rescue.Engaged {
		if ws.System.CPUTotalPercent >= rc.TriggerCPUPercent {
			e.rescue.Engaged = true
			e.rescue.EngagedSince = now
			e.rescue.BelowThresholdSince = time.Time{}
			e.rescue.ReservedCoreMask = reservedMask
			e.rescue.BackgroundCoreMask = bgMask
			e.rescue.ReservedCoreIndices = reservedIndices

			constrained := 0
			for _, p := range ws.Processes {
				if p.IsProtected || p.PID <= 4 || p.CPUPercent < 3.0 {
					continue
				}
				if p.IsForeground || (fgPID != 0 && p.PID == fgPID) || isProcessExempt(p, exempt) || isProcessExempt(p, shielded) {
					continue
				}
				st := e.ensureManaged(p)
				st.RescuePinned = true
				constrained++
				out = append(out, Decision{
					Timestamp:    now,
					Category:     "rescue_core",
					PID:          p.PID,
					ProcessName:  p.Name,
					AppName:      p.AppName,
					Action:       ActionSetAffinity,
					AffinityMask: bgMask,
					Reason:       fmt.Sprintf("Rescue Core engaged (System CPU %.1f%%): moved background workload off reserved P-Core(s) %v", ws.System.CPUTotalPercent, reservedIndices),
				})
			}
			e.rescue.ConstrainedProcesses = constrained
		}
		return out
	}

	// Currently engaged: check release condition
	if ws.System.CPUTotalPercent <= rc.ReleaseBelowPercent {
		if e.rescue.BelowThresholdSince.IsZero() {
			e.rescue.BelowThresholdSince = now
		} else if now.Sub(e.rescue.BelowThresholdSince) >= time.Duration(maxInt(rc.HoldSeconds, 3))*time.Second {
			for _, p := range ws.Processes {
				if st, ok := e.managed[p.PID]; ok && st.RescuePinned {
					st.RescuePinned = false
					out = append(out, Decision{
						Timestamp:    now,
						Category:     "rescue_core",
						PID:          p.PID,
						ProcessName:  p.Name,
						AppName:      p.AppName,
						Action:       ActionSetAffinity,
						AffinityMask: allMask,
						Reason:       fmt.Sprintf("Rescue Core released (System CPU %.1f%%): restored full core mask", ws.System.CPUTotalPercent),
					})
				}
			}
			e.rescue = RescueStatus{}
		}
	} else {
		e.rescue.BelowThresholdSince = time.Time{}
	}

	return out
}

func selectRescueCores(cores []hal.CoreSample, requested int, allMask uint64) (indices []int, reservedMask, bgMask uint64) {
	if requested < 1 {
		requested = 1
	}
	if requested >= len(cores) {
		requested = 1
	}
	// Prefer reserving high-performing P-Cores (IsEfficiency == false) so UI/compositor remains snappy.
	for i := 0; i < len(cores) && len(indices) < requested; i++ {
		if !cores[i].IsEfficiency && i < 63 {
			indices = append(indices, i)
			reservedMask |= (uint64(1) << uint(i))
		}
	}
	for i := 0; i < len(cores) && len(indices) < requested; i++ {
		bit := uint64(1) << uint(i)
		if (reservedMask & bit) == 0 {
			indices = append(indices, i)
			reservedMask |= bit
		}
	}
	bgMask = allMask &^ reservedMask
	if bgMask == 0 {
		bgMask = allMask
	}
	return indices, reservedMask, bgMask
}

func (e *Evaluator) evaluateMemoryGuard(
	now time.Time,
	ws *core.WorkspaceSnapshot,
	fgPID uint32,
	exempt map[string]bool,
) []Decision {
	mg := e.cfg.Memory
	if !mg.Enabled || !mg.AutoTrimBackgroundSet {
		return nil
	}
	triggered := ws.System.Memory.UsedPercent >= mg.TriggerUsedPercent || ws.System.Memory.PressureLevel == "critical"
	if !triggered {
		return nil
	}

	// Copy and sort by largest working set to trim top 3 background memory consumers
	candidates := make([]hal.ProcessSnapshot, 0, len(ws.Processes))
	for _, p := range ws.Processes {
		if p.IsProtected || p.PID <= 4 || p.WorkingSetBytes < 128*1024*1024 {
			continue
		}
		if p.IsForeground || (fgPID != 0 && p.PID == fgPID) || isProcessExempt(p, exempt) {
			continue
		}
		if lastTrim, ok := e.lastMemTrimAt[p.PID]; ok && now.Sub(lastTrim) < 90*time.Second {
			continue
		}
		candidates = append(candidates, p)
	}
	core.SortProcesses(candidates, core.SortByMemory)

	var out []Decision
	limit := 3
	if len(candidates) < limit {
		limit = len(candidates)
	}
	for i := 0; i < limit; i++ {
		p := candidates[i]
		e.lastMemTrimAt[p.PID] = now
		out = append(out, Decision{
			Timestamp:   now,
			Category:    "memory_guard",
			PID:         p.PID,
			ProcessName: p.Name,
			AppName:     p.AppName,
			Action:      ActionTrimMemory,
			Reason:      fmt.Sprintf("Memory Guard triggered (RAM %.1f%%, pressure=%s): trimming background working set (%d MiB)", ws.System.Memory.UsedPercent, ws.System.Memory.PressureLevel, p.WorkingSetBytes/(1024*1024)),
		})
	}
	return out
}

func (e *Evaluator) evaluateAppBudgets(
	now time.Time,
	ws *core.WorkspaceSnapshot,
	fgPID uint32,
	exempt map[string]bool,
) []Decision {
	rules := e.cfg.Governor.AppBudgets
	if len(rules) == 0 {
		return nil
	}

	var out []Decision
	for _, grp := range ws.Apps {
		if e.cfg.Governor.ProtectForeground && grp.HasForeground {
			for _, p := range grp.Processes {
				if st := e.managed[p.PID]; st != nil && st.Budget {
					e.Forget(p.PID)
					out = append(out, Decision{Timestamp: now, Category: "foreground_boost", PID: p.PID, ProcessName: p.Name, AppName: p.AppName, Action: ActionRestoreNormal, Reason: "Foreground application budget released"})
				}
			}
			continue
		}
		for _, rule := range rules {
			if !appGroupMatchesRule(grp, rule.AppMatch) {
				continue
			}

			// Enforce Efficiency Mode across the app group's non-exempt processes
			if rule.EnforceEcoMode {
				for _, p := range grp.Processes {
					if p.PID <= 4 || p.IsProtected || p.IsEcoMode || isProcessExempt(p, exempt) || (fgPID != 0 && p.PID == fgPID) {
						continue
					}
					st := e.ensureManaged(p)
					st.Budget = true
					if !st.ActiveEco {
						st.ActiveEco = true
						out = append(out, Decision{
							Timestamp:   now,
							Category:    "app_budget",
							PID:         p.PID,
							ProcessName: p.Name,
							AppName:     p.AppName,
							Action:      ActionSetEcoMode,
							EcoEnabled:  true,
							Reason:      fmt.Sprintf("App budget rule %q enforces Efficiency Mode", rule.AppMatch),
						})
					}
				}
			}

			// Enforce shared CPU budget across app group processes
			if rule.MaxCPUPercent > 0 && grp.TotalCPUPercent > rule.MaxCPUPercent {
				ratio := rule.MaxCPUPercent / grp.TotalCPUPercent
				for _, p := range grp.Processes {
					if p.PID <= 4 || p.IsProtected || p.CPUPercent < 2.0 || isProcessExempt(p, exempt) {
						continue
					}
					targetCap := p.CPUPercent * ratio
					if targetCap < 3.0 {
						targetCap = 3.0
					}
					st := e.ensureManaged(p)
					st.Budget = true
					if st.ActiveCPUCap == 0 || st.ActiveCPUCap-targetCap > 3.0 {
						st.ActiveCPUCap = targetCap
						out = append(out, Decision{
							Timestamp:   now,
							Category:    "app_budget",
							PID:         p.PID,
							ProcessName: p.Name,
							AppName:     p.AppName,
							Action:      ActionSetCPUCap,
							CPUCapPct:   targetCap,
							Reason:      fmt.Sprintf("App %q CPU %.1f%% exceeded budget %.1f%% -> proportional cap %.1f%%", grp.AppName, grp.TotalCPUPercent, rule.MaxCPUPercent, targetCap),
						})
					}
				}
			}

			// Enforce shared Memory budget across app group processes
			if rule.MaxMemoryMB > 0 && grp.TotalMemBytes > rule.MaxMemoryMB*1024*1024 {
				for _, p := range grp.Processes {
					if p.PID <= 4 || p.IsProtected || p.WorkingSetBytes < 64*1024*1024 || isProcessExempt(p, exempt) {
						continue
					}
					if lastTrim, ok := e.lastMemTrimAt[p.PID]; ok && now.Sub(lastTrim) < 60*time.Second {
						continue
					}
					e.lastMemTrimAt[p.PID] = now
					out = append(out, Decision{
						Timestamp:   now,
						Category:    "app_budget",
						PID:         p.PID,
						ProcessName: p.Name,
						AppName:     p.AppName,
						Action:      ActionTrimMemory,
						Reason:      fmt.Sprintf("App %q memory %d MiB exceeded budget %d MiB", grp.AppName, grp.TotalMemBytes/(1024*1024), rule.MaxMemoryMB),
					})
				}
			}
		}
	}
	return out
}

func (e *Evaluator) ensureManaged(p hal.ProcessSnapshot) *ManagedProcessState {
	st, ok := e.managed[p.PID]
	if !ok {
		st = &ManagedProcessState{
			PID:            p.PID,
			Name:           p.Name,
			AppName:        p.AppName,
			PeakCPUPercent: p.CPUPercent,
			LadderStage:    -1,
		}
		e.managed[p.PID] = st
	}
	return st
}

func buildLowerSet(items []string) map[string]bool {
	set := make(map[string]bool, len(items))
	for _, it := range items {
		trimmed := strings.TrimSpace(strings.ToLower(it))
		if trimmed != "" {
			set[trimmed] = true
			set[strings.TrimSuffix(trimmed, ".exe")] = true
		}
	}
	return set
}

func isProcessExempt(p hal.ProcessSnapshot, set map[string]bool) bool {
	if len(set) == 0 {
		return false
	}
	n := strings.ToLower(p.Name)
	app := strings.ToLower(p.AppName)
	return set[n] || set[strings.TrimSuffix(n, ".exe")] || set[app]
}

func matchesAnyPattern(p hal.ProcessSnapshot, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	nameLower := strings.ToLower(p.Name)
	baseNoExt := strings.TrimSuffix(nameLower, filepath.Ext(nameLower))
	for _, raw := range patterns {
		pat := strings.TrimSpace(strings.ToLower(raw))
		if pat == "" {
			continue
		}
		if pat == nameLower || pat == baseNoExt {
			return true
		}
		if matched, err := filepath.Match(pat, nameLower); err == nil && matched {
			return true
		}
	}
	return false
}

func appGroupMatchesRule(grp core.AppGroup, pattern string) bool {
	pat := strings.TrimSpace(strings.ToLower(pattern))
	if pat == "" {
		return false
	}
	appLower := strings.ToLower(grp.AppName)
	if appLower == pat || strings.Contains(appLower, pat) {
		return true
	}
	for _, p := range grp.Processes {
		pLower := strings.ToLower(p.Name)
		if pLower == pat || strings.TrimSuffix(pLower, ".exe") == pat {
			return true
		}
	}
	return false
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
