package engine

import (
	"context"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/policy"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/storage"
)

// Engine coordinates periodic telemetry sampling, Governor policy evaluation,
// dry-run or live OS enforcement, SQLite persistence, and optional local IPC serving.
type Engine struct {
	env       *portable.Environment
	sampler   *core.Sampler
	store     *storage.Store
	evaluator *policy.Evaluator
	applied   map[uint32]*appliedState

	mu        sync.Mutex
	cfg       portable.Config
	startedAt time.Time
	running   bool
	cancelFn  context.CancelFunc
	wg        sync.WaitGroup
	onTick    func(*core.WorkspaceSnapshot, []storage.GovernorEvent)

	samplesCollected   atomic.Uint64
	decisionsSimulated atomic.Uint64
	decisionsEnforced  atomic.Uint64
	actionErrors       atomic.Uint64

	// idle: no visible UI consumer; sampling slows down to save CPU/battery.
	idle atomic.Bool
	wake chan struct{}
}

// idleIntervalMs is the sampling period used while no UI window is visible.
const idleIntervalMs = 3000

// SetIdle switches between full-rate sampling (UI visible) and low-power sampling (UI hidden/closed).
// Keep the configured cadence when enforcement is active.
func (e *Engine) SetIdle(idle bool) {
	prev := e.idle.Swap(idle)
	if prev == idle {
		return
	}
	if idle {
		return
	}
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

func (e *Engine) IsIdle() bool { return e.idle.Load() }

func (e *Engine) currentInterval(baseMs int) time.Duration {
	e.mu.Lock()
	enforcing := e.cfg.Governor.Enabled && !e.cfg.Governor.DryRun
	e.mu.Unlock()
	if !enforcing && e.idle.Load() && baseMs < idleIntervalMs {
		return idleIntervalMs * time.Millisecond
	}
	return time.Duration(baseMs) * time.Millisecond
}

func New(env *portable.Environment, cfg portable.Config, sampler *core.Sampler, store *storage.Store) *Engine {
	return &Engine{
		env:       env,
		cfg:       cfg,
		sampler:   sampler,
		store:     store,
		evaluator: policy.NewEvaluator(cfg),
		applied:   make(map[uint32]*appliedState),
		wake:      make(chan struct{}, 1),
	}
}

// SetTickCallback registers an optional listener invoked after every sampling & policy cycle (used by Gio UI / CLI).
func (e *Engine) SetTickCallback(fn func(*core.WorkspaceSnapshot, []storage.GovernorEvent)) {
	e.mu.Lock()
	e.onTick = fn
	e.mu.Unlock()
}

func (e *Engine) Sampler() *core.Sampler {
	return e.sampler
}

// Start launches the embedded Governor background loop and optional local IPC server.
func (e *Engine) Start(parent context.Context, enableIPC bool) error {
	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return nil
	}
	ctx, cancel := context.WithCancel(parent)
	e.cancelFn = cancel
	e.startedAt = time.Now()
	e.running = true
	intervalMs := e.cfg.Sampling.IntervalMs
	retentionHrs := e.cfg.Sampling.HistoryRetention
	ipcAddr := e.env.SocketOrPipe
	e.mu.Unlock()

	if intervalMs < 250 {
		intervalMs = 1000
	}

	if e.store != nil && retentionHrs > 0 {
		_ = e.store.PruneOlderThan(ctx, retentionHrs)
	}

	// Prime initial snapshot immediately so UI / IPC callers never wait a full second.
	e.step(ctx)

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		sampleTimer := time.NewTimer(e.currentInterval(intervalMs))
		pruneTicker := time.NewTicker(30 * time.Minute)
		defer sampleTimer.Stop()
		defer pruneTicker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-sampleTimer.C:
				e.step(ctx)
				sampleTimer.Reset(e.currentInterval(intervalMs))
			case <-e.wake:
				if !sampleTimer.Stop() {
					select {
					case <-sampleTimer.C:
					default:
					}
				}
				e.step(ctx)
				sampleTimer.Reset(e.currentInterval(intervalMs))
			case <-pruneTicker.C:
				e.mu.Lock()
				ret := e.cfg.Sampling.HistoryRetention
				e.mu.Unlock()
				if e.store != nil && ret > 0 {
					_ = e.store.PruneOlderThan(ctx, ret)
				}
			}
		}
	}()

	if enableIPC && ipcAddr != "" {
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			_ = serveLocalIPC(ctx, ipcAddr, e.handleIPC)
		}()
	}

	return nil
}

// Stop halts background goroutines and releases any active CPU caps held by this engine.
func (e *Engine) Stop() {
	e.mu.Lock()
	if !e.running {
		e.mu.Unlock()
		return
	}
	cancel := e.cancelFn
	e.running = false
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	e.wg.Wait()

	e.mu.Lock()
	defer e.mu.Unlock()
	e.releaseAll()
	e.evaluator = policy.NewEvaluator(e.cfg)
}

// Status returns a thread-safe snapshot of current Governor & Runtime telemetry.
func (e *Engine) Status() RuntimeStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	pending := 0
	for _, a := range e.applied {
		if a.pending {
			pending++
		}
	}
	return RuntimeStatus{
		PendingRestores:    pending,
		Running:            e.running,
		Mode:               e.env.Mode,
		Backend:            e.sampler.Provider().Name(),
		PID:                os.Getpid(),
		StartedAt:          e.startedAt,
		GovernorEnabled:    e.cfg.Governor.Enabled,
		DryRun:             e.cfg.Governor.DryRun,
		SamplesCollected:   e.samplesCollected.Load(),
		DecisionsSimulated: e.decisionsSimulated.Load(),
		DecisionsEnforced:  e.decisionsEnforced.Load(),
		ActionErrors:       e.actionErrors.Load(),
		Rescue:             e.evaluator.RescueState(),
		ActiveManaged:      e.evaluator.ActiveManaged(),
	}
}

// SetDryRun toggles dry-run vs live enforcement dynamically and persists to config.toml.
func (e *Engine) SetDryRun(dryRun bool) error {
	_, err := e.UpdateConfig(func(cfg *portable.Config) error { cfg.Governor.DryRun = dryRun; return nil })
	return err
}

func cloneConfig(cfg portable.Config) portable.Config {
	cfg.Governor.AppBudgets = slices.Clone(cfg.Governor.AppBudgets)
	cfg.Governor.BlockedProcesses = slices.Clone(cfg.Governor.BlockedProcesses)
	cfg.Governor.Ladder = slices.Clone(cfg.Governor.Ladder)
	cfg.Governor.ExemptApps = slices.Clone(cfg.Governor.ExemptApps)
	cfg.Rescue.ShieldedProcesses = slices.Clone(cfg.Rescue.ShieldedProcesses)
	return cfg
}

func (e *Engine) Config() portable.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return cloneConfig(e.cfg)
}

// Publish the exact configuration saved on disk. A failed edit or write never
// mutates a slice already in use by the live evaluator.
func (e *Engine) UpdateConfig(edit func(*portable.Config) error) (portable.Config, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	next := cloneConfig(e.cfg)
	if err := edit(&next); err != nil {
		return portable.Config{}, err
	}
	if err := portable.SaveConfig(e.env.ConfigPath, next); err != nil {
		return portable.Config{}, fmt.Errorf("save config: %w", err)
	}
	e.installConfig(next)
	return cloneConfig(next), nil
}

func (e *Engine) ReloadConfig() (portable.Config, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	next, err := portable.LoadOrInitConfig(e.env.ConfigPath)
	if err != nil {
		return portable.Config{}, err
	}
	e.installConfig(next)
	return cloneConfig(next), nil
}

func (e *Engine) installConfig(next portable.Config) {
	if !reflect.DeepEqual(e.cfg.Governor, next.Governor) || !reflect.DeepEqual(e.cfg.Rescue, next.Rescue) || e.cfg.Memory != next.Memory {
		e.releaseAll()
		e.evaluator = policy.NewEvaluator(next)
	}
	e.cfg = next
	if e.store != nil {
		_ = e.store.RecordEvent(context.Background(), storage.GovernorEvent{DryRun: next.Governor.DryRun, Category: "config", ProcessName: "overtop", Action: "reload_config", Details: fmt.Sprintf("Governor enabled=%v dry_run=%v", next.Governor.Enabled, next.Governor.DryRun)})
	}
}

func (e *Engine) step(ctx context.Context) {
	ws, err := e.sampler.Collect(ctx)
	if err != nil || ws == nil {
		return
	}
	e.processSnapshot(ctx, ws)
}

func (e *Engine) processSnapshot(ctx context.Context, ws *core.WorkspaceSnapshot) {
	e.samplesCollected.Add(1)

	e.mu.Lock()
	// Dry runs never touch the provider. Allocate the identity lookup only
	// when we need to release an existing action or apply a fresh one.
	var current map[uint32]*hal.ProcessSnapshot
	if len(e.applied) > 0 {
		current = e.reconcile(ws.Processes)
	}
	decisions := e.evaluator.Evaluate(ws)
	dryRun := e.cfg.Governor.DryRun
	if !dryRun && len(decisions) > 0 && current == nil {
		current = e.reconcile(ws.Processes)
	}
	cb := e.onTick

	var events []storage.GovernorEvent
	for _, dec := range decisions {
		details := dec.Reason
		if ws.System.OS == "darwin" && (dec.Action == policy.ActionTrimMemory || dec.Action == policy.ActionSetAffinity) {
			details = "macOS Background QoS: " + details
		}
		if dryRun {
			e.decisionsSimulated.Add(1)
			details = "[DRY-RUN] " + details
		} else {
			p := current[dec.PID]
			if p == nil {
				e.actionErrors.Add(1)
				continue
			}
			if err := e.apply(*p, dec); err != nil {
				e.evaluator.Forget(dec.PID)
				if a := e.applied[dec.PID]; a != nil {
					a.pending = true
				}
				e.actionErrors.Add(1)
				details = fmt.Sprintf("%s (apply error: %v)", details, err)
			} else {
				e.decisionsEnforced.Add(1)
			}
		}

		ev := storage.GovernorEvent{
			Timestamp:   dec.Timestamp,
			DryRun:      dryRun,
			Category:    dec.Category,
			PID:         dec.PID,
			ProcessName: dec.ProcessName,
			Action:      string(dec.Action),
			Details:     details,
		}
		events = append(events, ev)
		if e.store != nil {
			_ = e.store.RecordEvent(ctx, ev)
		}
	}

	e.mu.Unlock()
	if cb != nil {
		cb(ws, events)
	}
}

func applyDecision(prov hal.Provider, dec policy.Decision) error {
	switch dec.Action {
	case policy.ActionSetPriority:
		return prov.SetPriority(dec.PID, dec.Priority)
	case policy.ActionSetEcoMode:
		return prov.SetEcoMode(dec.PID, dec.EcoEnabled)
	case policy.ActionSetCPUCap:
		return prov.SetCPUCap(dec.PID, dec.CPUCapPct)
	case policy.ActionClearCPUCap:
		return prov.ClearCPUCap(dec.PID)
	case policy.ActionSetAffinity:
		return prov.SetAffinity(dec.PID, dec.AffinityMask)
	case policy.ActionSuspend:
		return prov.SuspendProcess(dec.PID)
	case policy.ActionResume:
		return prov.ResumeProcess(dec.PID)
	case policy.ActionTrimMemory:
		return prov.TrimWorkingSet(dec.PID)
	case policy.ActionTerminate:
		return prov.KillProcess(dec.PID, false)

	default:
		return fmt.Errorf("unknown governor action %q", dec.Action)
	}
}

func handleIPCConn(conn io.ReadWriteCloser, handler func(IPCRequest) IPCResponse) {
	defer conn.Close()
	var req IPCRequest
	if err := readFrame(conn, &req); err != nil {
		return
	}
	resp := handler(req)
	_ = writeFrame(conn, resp)
}

func (e *Engine) handleIPC(req IPCRequest) IPCResponse {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	switch req.Command {
	case CmdPing, CmdGetStatus:
		st := e.Status()
		return IPCResponse{OK: true, Status: &st}

	case CmdGetSnapshot:
		snap := e.sampler.Latest()
		if snap == nil {
			var err error
			snap, err = e.sampler.Collect(ctx)
			if err != nil {
				return IPCResponse{OK: false, Error: err.Error()}
			}
		}
		return IPCResponse{OK: true, Snapshot: snap}

	case CmdListEvents:
		if e.store == nil {
			return IPCResponse{OK: true}
		}
		evs, err := e.store.ListEvents(ctx, req.Limit)
		if err != nil {
			return IPCResponse{OK: false, Error: err.Error()}
		}
		return IPCResponse{OK: true, Events: evs}

	case CmdQuerySpikes:
		if e.store == nil {
			return IPCResponse{OK: true}
		}
		center := time.UnixMilli(req.SpikeCenterMs)
		win := time.Duration(req.SpikeWindowMs) * time.Millisecond
		culprits, err := e.store.AttributeSpike(ctx, center, win)
		if err != nil {
			return IPCResponse{OK: false, Error: err.Error()}
		}
		return IPCResponse{OK: true, Culprits: culprits}

	case CmdSetDryRun:
		if err := e.SetDryRun(req.DryRun); err != nil {
			return IPCResponse{OK: false, Error: err.Error()}
		}
		st := e.Status()
		return IPCResponse{OK: true, Status: &st}

	case CmdReloadConfig:
		if _, err := e.ReloadConfig(); err != nil {
			return IPCResponse{OK: false, Error: err.Error()}
		}
		st := e.Status()
		return IPCResponse{OK: true, Status: &st}

	default:
		return IPCResponse{OK: false, Error: fmt.Sprintf("unknown IPC command %q", req.Command)}
	}
}
