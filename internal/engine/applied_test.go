package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/policy"
	"github.com/huntandharden/OverTop/internal/portable"
)

type fakeGovernor struct {
	hal.Provider
	process hal.ProcessSnapshot
	cap     float64
	fail    bool
	cleared int
}

func (f *fakeGovernor) Name() string { return "mock" }
func (f *fakeGovernor) ListProcesses(context.Context) ([]hal.ProcessSnapshot, error) {
	return []hal.ProcessSnapshot{f.process}, nil
}
func (f *fakeGovernor) SampleSystem(context.Context) (*hal.SystemSample, error) {
	return &hal.SystemSample{Timestamp: time.Now(), CPUTotalPercent: 45, Cores: []hal.CoreSample{{}, {}}}, nil
}
func (f *fakeGovernor) SetEcoMode(_ uint32, v bool) error { f.process.IsEcoMode = v; return nil }
func (f *fakeGovernor) SetPriority(_ uint32, v hal.PriorityClass) error {
	f.process.Priority = v
	return nil
}
func (f *fakeGovernor) SetAffinity(_ uint32, v uint64) error { f.process.AffinityMask = v; return nil }
func (f *fakeGovernor) SetCPUCap(_ uint32, v float64) error {
	if f.fail {
		return errors.New("mock failure")
	}
	f.cap = v
	return nil
}
func (f *fakeGovernor) ClearCPUCap(uint32) error { f.cap = 0; f.cleared++; return nil }

func fakeEngine(t *testing.T) (*Engine, *fakeGovernor) {
	t.Helper()
	env, err := portable.Resolve(true, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := portable.DefaultConfig()
	cfg.Governor.AppBudgets = []portable.AppBudgetRule{{AppMatch: "sample", MaxCPUPercent: 10, EnforceEcoMode: true}}
	f := &fakeGovernor{process: hal.ProcessSnapshot{PID: 701, Name: "sample", AppName: "sample", StartTime: time.Now(), CPUPercent: 20, Priority: hal.PriorityAboveNormal, AffinityMask: 7}}
	return New(env, cfg, core.NewSampler(f, nil, 10), nil), f
}
func TestSimulateApplyAndRelease(t *testing.T) {
	for _, mode := range []string{"off", "dry-run", "remove", "foreground", "stop"} {
		t.Run(mode, func(t *testing.T) {
			e, f := fakeEngine(t)
			ctx := context.Background()
			ws := &core.WorkspaceSnapshot{System: &hal.SystemSample{Timestamp: time.Now()}}
			tick := func() {
				ws.Processes = []hal.ProcessSnapshot{f.process}
				ws.Apps = core.GroupByApp(ws.Processes)
				ws.System.Timestamp = ws.System.Timestamp.Add(time.Second)
				e.processSnapshot(ctx, ws)
			}
			tick()
			if len(e.applied) != 0 || f.cap != 0 || f.process.IsEcoMode || e.Status().DecisionsSimulated != 2 {
				t.Fatal("simulation changed provider")
			}
			if err := e.SetDryRun(false); err != nil {
				t.Fatal(err)
			}
			tick()
			if f.cap != 10 || !f.process.IsEcoMode {
				t.Fatalf("missing enforcement cap=%v eco=%v", f.cap, f.process.IsEcoMode)
			}
			switch mode {
			case "foreground":
				f.process.IsForeground = true
				tick()
			case "stop":
				e.running = true
				e.Stop()
			default:
				_, err := e.UpdateConfig(func(c *portable.Config) error {
					switch mode {
					case "off":
						c.Governor.Enabled = false
					case "dry-run":
						c.Governor.DryRun = true
					case "remove":
						c.Governor.AppBudgets = nil
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			if f.cap != 0 || f.process.IsEcoMode || f.cleared != 1 || len(e.applied) != 0 {
				t.Fatal("owned changes not released")
			}
		})
	}
}
func TestRestoreIdentityAndFailedApply(t *testing.T) {
	e, f := fakeEngine(t)
	p := f.process
	f.fail = true
	if e.apply(p, policy.Decision{PID: p.PID, Action: policy.ActionSetCPUCap, CPUCapPct: 10}) == nil || len(e.applied) != 0 {
		t.Fatal("failed cap was tracked")
	}
	for _, d := range []policy.Decision{{PID: p.PID, Action: policy.ActionSetPriority, Priority: hal.PriorityIdle}, {PID: p.PID, Action: policy.ActionSetAffinity, AffinityMask: 2}} {
		if err := e.apply(p, d); err != nil {
			t.Fatal(err)
		}
	}
	e.releaseAll()
	if f.process.Priority != p.Priority || f.process.AffinityMask != p.AffinityMask {
		t.Fatal("incorrect original state")
	}
	if err := e.apply(p, policy.Decision{PID: p.PID, Action: policy.ActionSetPriority, Priority: hal.PriorityIdle}); err != nil {
		t.Fatal(err)
	}
	f.process.StartTime = p.StartTime.Add(time.Second)
	e.releaseAll()
	if f.process.Priority != hal.PriorityIdle {
		t.Fatal("restored a recycled PID")
	}
}
func TestConfigFailurePreservesEngine(t *testing.T) {
	e, _ := fakeEngine(t)
	e.env.ConfigPath = t.TempDir()
	_, err := e.UpdateConfig(func(c *portable.Config) error {
		c.Governor.AppBudgets[0].MaxCPUPercent = 99
		c.Governor.DryRun = false
		return nil
	})
	if err == nil || !e.Config().Governor.DryRun || e.Config().Governor.AppBudgets[0].MaxCPUPercent != 10 {
		t.Fatal("failed edit changed live state")
	}
}

func BenchmarkPolicy400(b *testing.B) {
	ps := make([]hal.ProcessSnapshot, 400)
	for i := range ps {
		ps[i] = hal.ProcessSnapshot{PID: uint32(i + 10), Name: "sample.exe", AppName: "App", CPUPercent: 0.1}
	}
	ws := &core.WorkspaceSnapshot{System: &hal.SystemSample{Timestamp: time.Now()}, Processes: ps, Apps: core.GroupByApp(ps)}
	e := New(&portable.Environment{}, portable.DefaultConfig(), core.NewSampler(&fakeGovernor{}, nil, 10), nil)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.processSnapshot(context.Background(), ws)
	}
}

func TestIdleCadence(t *testing.T) {
	e, _ := fakeEngine(t)
	e.SetIdle(true)
	if e.currentInterval(1000) != 3*time.Second {
		t.Fatal("idle sampling")
	}
	if err := e.SetDryRun(false); err != nil {
		t.Fatal(err)
	}
	if e.currentInterval(1000) != time.Second {
		t.Fatal("enforcement delayed")
	}
	e.SetIdle(false)
	if e.currentInterval(500) != 500*time.Millisecond {
		t.Fatal("foreground interval")
	}
}
