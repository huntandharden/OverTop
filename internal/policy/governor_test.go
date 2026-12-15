package policy

import (
	"testing"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/portable"
)

func TestEscalationLadderAndForegroundRestore(t *testing.T) {
	cfg := portable.DefaultConfig()
	cfg.Governor.SustainedSeconds = 4
	cfg.Rescue.Enabled = false
	cfg.Memory.Enabled = false

	ev := NewEvaluator(cfg)
	t0 := time.Now()

	makeSnap := func(at time.Time, cpuPct float64, fgPID uint32) *core.WorkspaceSnapshot {
		procs := []hal.ProcessSnapshot{
			{PID: 500, PPID: 1, Name: "worker.exe", AppName: "HeavyApp", CPUPercent: cpuPct, WorkingSetBytes: 300 * 1024 * 1024, IsForeground: fgPID == 500},
			{PID: 4, PPID: 0, Name: "System", AppName: "System", CPUPercent: 60.0, IsProtected: true},
		}
		return &core.WorkspaceSnapshot{
			System: &hal.SystemSample{
				Timestamp:       at,
				CPUTotalPercent: cpuPct,
				Cores:           []hal.CoreSample{{Index: 0}, {Index: 1}},
				ForegroundPID:   fgPID,
			},
			Processes: procs,
			Apps:      core.GroupByApp(procs),
		}
	}

	// T+0s: high CPU starts, no escalation yet
	if decs := ev.Evaluate(makeSnap(t0, 65.0, 100)); len(decs) != 0 {
		t.Fatalf("expected 0 decisions at t0, got %+v", decs)
	}

	// T+5s: sustained >= 4s -> Stage 1 (priority = below_normal), System PID 4 untouched!
	decs1 := ev.Evaluate(makeSnap(t0.Add(5*time.Second), 68.0, 100))
	if len(decs1) != 1 || decs1[0].PID != 500 || decs1[0].Action != ActionSetPriority || decs1[0].Priority != hal.PriorityBelowNormal {
		t.Fatalf("expected stage 1 priority below_normal on PID 500, got %+v", decs1)
	}

	// T+10s: sustained continues -> Stage 2 (eco_qos)
	decs2 := ev.Evaluate(makeSnap(t0.Add(10*time.Second), 70.0, 100))
	if len(decs2) != 1 || decs2[0].Action != ActionSetEcoMode || !decs2[0].EcoEnabled {
		t.Fatalf("expected stage 2 eco_qos, got %+v", decs2)
	}

	// T+15s: sustained continues -> Stage 3 (cpu_cap_relative = 50% of 70% peak = 35%)
	decs3 := ev.Evaluate(makeSnap(t0.Add(15*time.Second), 66.0, 100))
	if len(decs3) != 1 || decs3[0].Action != ActionSetCPUCap || decs3[0].CPUCapPct != 35.0 {
		t.Fatalf("expected stage 3 relative CPU cap 35%%, got %+v", decs3)
	}

	// T+16s: user clicks into HeavyApp (PID 500 becomes foreground) -> instant restore!
	decsFG := ev.Evaluate(makeSnap(t0.Add(16*time.Second), 66.0, 500))
	if len(decsFG) != 1 || decsFG[0].Action != ActionRestoreNormal {
		t.Fatalf("expected immediate foreground restore, got %+v", decsFG)
	}
}

func TestRescueCoreEngageAndRelease(t *testing.T) {
	cfg := portable.DefaultConfig()
	cfg.Governor.Ladder = nil // Isolate Rescue Core test
	cfg.Rescue.Enabled = true
	cfg.Rescue.TriggerCPUPercent = 90.0
	cfg.Rescue.ReleaseBelowPercent = 70.0
	cfg.Rescue.HoldSeconds = 4
	cfg.Rescue.ReservedCores = 1
	cfg.Memory.Enabled = false

	ev := NewEvaluator(cfg)
	t0 := time.Now()

	cores := []hal.CoreSample{
		{Index: 0, IsEfficiency: false}, // P-Core #0 -> should be reserved!
		{Index: 1, IsEfficiency: false},
		{Index: 2, IsEfficiency: true},
		{Index: 3, IsEfficiency: true},
	}

	snapOverload := &core.WorkspaceSnapshot{
		System: &hal.SystemSample{
			Timestamp:       t0,
			CPUTotalPercent: 95.5,
			Cores:           cores,
			ForegroundPID:   200,
		},
		Processes: []hal.ProcessSnapshot{
			{PID: 150, Name: cfg.Rescue.ShieldedProcesses[0], AppName: "Protected desktop", CPUPercent: 8.0},
			{PID: 200, Name: "editor.exe", AppName: "Editor", CPUPercent: 25.0, IsForeground: true},
			{PID: 888, Name: "render_bg.exe", AppName: "Renderer", CPUPercent: 62.0},
		},
	}

	decs := ev.Evaluate(snapOverload)
	if !ev.RescueState().Engaged {
		t.Fatalf("expected Rescue Core engaged")
	}
	// Only background PID 888 should be moved off core 0 (allMask=0xF, reserved=0x1 -> bgMask=0xE)
	if len(decs) != 1 || decs[0].PID != 888 || decs[0].Action != ActionSetAffinity || decs[0].AffinityMask != 0xE {
		t.Fatalf("expected PID 888 pinned to bgMask 0xE, got %+v", decs)
	}

	// Cool down at T+1s (starts hold timer) and T+6s (exceeds 4s hold -> releases)
	snapCool1 := core.WorkspaceSnapshot{Processes: snapOverload.Processes}
	sysCool1 := *snapOverload.System
	sysCool1.Timestamp = t0.Add(1 * time.Second)
	sysCool1.CPUTotalPercent = 40.0
	snapCool1.System = &sysCool1
	_ = ev.Evaluate(&snapCool1)
	if !ev.RescueState().Engaged {
		t.Fatalf("expected Rescue Core still holding during cooldown window")
	}

	snapCool2 := core.WorkspaceSnapshot{Processes: snapCool1.Processes}
	sysCool2 := sysCool1
	sysCool2.Timestamp = t0.Add(6 * time.Second)
	snapCool2.System = &sysCool2
	relDecs := ev.Evaluate(&snapCool2)
	if ev.RescueState().Engaged {
		t.Fatalf("expected Rescue Core disengaged after hold window")
	}
	if len(relDecs) != 1 || relDecs[0].PID != 888 || relDecs[0].AffinityMask != 0xF {
		t.Fatalf("expected PID 888 restored to full mask 0xF, got %+v", relDecs)
	}
}

func TestMemoryGuardAppBudgetsAndBlocking(t *testing.T) {
	cfg := portable.DefaultConfig()
	cfg.Governor.Ladder = nil
	cfg.Rescue.Enabled = false
	cfg.Memory.Enabled = true
	cfg.Memory.TriggerUsedPercent = 85.0
	cfg.Governor.BlockedProcesses = []string{"bloat_miner.exe"}
	cfg.Governor.AppBudgets = []portable.AppBudgetRule{
		{AppMatch: "ElectronChat", MaxCPUPercent: 20.0, EnforceEcoMode: true},
	}

	ev := NewEvaluator(cfg)
	now := time.Now()
	procs := []hal.ProcessSnapshot{
		{PID: 701, Name: "bloat_miner.exe", AppName: "Miner", CPUPercent: 40.0},
		{PID: 702, Name: "chat.exe", AppName: "ElectronChat", CPUPercent: 30.0, WorkingSetBytes: 600 * 1024 * 1024},
		{PID: 703, Name: "chat_helper.exe", AppName: "ElectronChat", CPUPercent: 10.0, WorkingSetBytes: 300 * 1024 * 1024},
	}
	ws := &core.WorkspaceSnapshot{
		System: &hal.SystemSample{
			Timestamp:       now,
			CPUTotalPercent: 50.0,
			Cores:           []hal.CoreSample{{Index: 0}, {Index: 1}},
			Memory: hal.MemoryStats{
				UsedPercent:   91.0,
				PressureLevel: "critical",
			},
		},
		Processes: procs,
		Apps:      core.GroupByApp(procs),
	}

	decs := ev.Evaluate(ws)
	var sawBlock, sawTrim, sawBudgetEco, sawBudgetCap bool
	for _, d := range decs {
		switch {
		case d.Category == "block" && d.PID == 701 && d.Action == ActionTerminate:
			sawBlock = true
		case d.Category == "memory_guard" && d.Action == ActionTrimMemory:
			sawTrim = true
		case d.Category == "app_budget" && d.Action == ActionSetEcoMode:
			sawBudgetEco = true
		case d.Category == "app_budget" && d.Action == ActionSetCPUCap:
			sawBudgetCap = true
		}
	}
	if !sawBlock || !sawTrim || !sawBudgetEco || !sawBudgetCap {
		t.Fatalf("missing expected policy actions (block=%v trim=%v eco=%v cap=%v): %+v",
			sawBlock, sawTrim, sawBudgetEco, sawBudgetCap, decs)
	}
}
