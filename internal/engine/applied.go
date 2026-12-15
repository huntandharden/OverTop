package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/policy"
)

// Only actions actually accepted by the provider acquire a rollback obligation.
// Never send a rollback to a new process which happens to have the same PID.
type appliedState struct {
	start                                                                               time.Time
	priority                                                                            hal.PriorityClass
	affinity                                                                            uint64
	eco                                                                                 bool
	changedPriority, changedAffinity, changedEco, capped, suspended, pending, rescueEco bool
}

func (a *appliedState) empty() bool {
	return !a.changedPriority && !a.changedAffinity && !a.changedEco && !a.capped && !a.suspended && !a.rescueEco
}

func (e *Engine) restore(pid uint32, affinityOnly bool) error {
	a := e.applied[pid]
	if a == nil {
		return nil
	}
	prov := e.sampler.Provider()
	var errs []error
	undo := func(flag *bool, fn func() error) {
		if !*flag {
			return
		}
		if err := fn(); err != nil {
			errs = append(errs, err)
		} else {
			*flag = false
		}
	}
	undo(&a.changedAffinity, func() error { return prov.SetAffinity(pid, a.affinity) })
	if !affinityOnly {
		undo(&a.suspended, func() error { return prov.ResumeProcess(pid) })
		undo(&a.capped, func() error { return prov.ClearCPUCap(pid) })
		if a.rescueEco {
			a.rescueEco = false
			a.changedEco = true
		}
		undo(&a.changedEco, func() error { return prov.SetEcoMode(pid, a.eco) })
		undo(&a.changedPriority, func() error { return prov.SetPriority(pid, a.priority) })
	}
	if a.empty() {
		delete(e.applied, pid)
	}
	return errors.Join(errs...)
}

func (e *Engine) reconcile(procs []hal.ProcessSnapshot) map[uint32]*hal.ProcessSnapshot {
	current := make(map[uint32]*hal.ProcessSnapshot, len(procs))
	for i := range procs {
		current[procs[i].PID] = &procs[i]
	}
	for pid, a := range e.applied {
		p, alive := current[pid]
		if !alive || (!p.StartTime.IsZero() && !a.start.Equal(p.StartTime)) {
			delete(e.applied, pid)
			e.evaluator.Forget(pid)
			continue
		}
		if a.pending && !p.StartTime.IsZero() {
			if err := e.restore(pid, false); err != nil {
				e.actionErrors.Add(1)
			}
		}
	}
	return current
}

func (e *Engine) releaseAll() {
	if len(e.applied) == 0 {
		return
	}
	for _, a := range e.applied {
		a.pending = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	procs, err := e.sampler.Provider().ListProcesses(ctx)
	if err != nil {
		e.actionErrors.Add(1)
		return
	}
	e.reconcile(procs)
}

func (e *Engine) apply(p hal.ProcessSnapshot, d policy.Decision) error {
	if p.PID != d.PID || p.PID <= 4 || p.StartTime.IsZero() || p.IsProtected {
		return fmt.Errorf("process identity unavailable")
	}
	darwin := e.sampler.Provider().Name() == "darwin-mach"
	a := e.applied[d.PID]
	if a != nil && a.pending {
		return fmt.Errorf("restore pending")
	}
	if d.Action == policy.ActionRestoreNormal {
		return e.restore(d.PID, false)
	}
	if d.Action == policy.ActionSetAffinity && d.Category == "rescue_core" && !e.evaluator.RescueState().Engaged {
		if darwin && a != nil && a.rescueEco {
			if !a.changedEco {
				if err := e.sampler.Provider().SetEcoMode(d.PID, a.eco); err != nil {
					return err
				}
			}
			a.rescueEco = false
		}
		return e.restore(d.PID, true)
	}
	if a == nil {
		a = &appliedState{start: p.StartTime, priority: p.Priority, affinity: p.AffinityMask, eco: p.IsEcoMode}
	}
	if d.Action == policy.ActionSetAffinity && !darwin {
		d.AffinityMask &= a.affinity
		if d.AffinityMask == 0 {
			return fmt.Errorf("no restorable CPU affinity")
		}
	}
	if d.Action == policy.ActionSetCPUCap && !a.capped {
		if owner, ok := e.sampler.Provider().(interface{ HasCPUCap(uint32) bool }); ok && owner.HasCPUCap(d.PID) {
			return fmt.Errorf("manual CPU cap already active")
		}
	}
	if err := applyDecision(e.sampler.Provider(), d); err != nil {
		return err
	}
	switch d.Action {
	case policy.ActionSetPriority:
		a.changedPriority = true
	case policy.ActionSetEcoMode:
		a.changedEco = true
	case policy.ActionSetCPUCap:
		a.capped = true
	case policy.ActionSetAffinity:
		if darwin {
			a.rescueEco = true
		} else {
			a.changedAffinity = true
		}
	case policy.ActionSuspend:
		a.suspended = true
	case policy.ActionTrimMemory:
		if darwin {
			a.changedEco = true
		}
	}
	if !a.empty() {
		e.applied[d.PID] = a
	}
	return nil
}
