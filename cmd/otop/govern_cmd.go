package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/engine"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/storage"
)

func cmdGovern(env *portable.Environment, cfg portable.Config, sampler *core.Sampler, store *storage.Store, args []string) {
	sub := "status"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(args[0])
		rest = args[1:]
	}

	switch sub {
	case "status":
		fs := flag.NewFlagSet("govern status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Emit JSON")
		_ = fs.Parse(rest)

		resp, err := engine.CallIPC(env.SocketOrPipe, engine.IPCRequest{Command: engine.CmdGetStatus}, 400*time.Millisecond)
		if err == nil && resp != nil && resp.Status != nil {
			if *asJSON {
				writeJSON(resp.Status)
				return
			}
			st := resp.Status
			modeBadge := "ENFORCING"
			if st.DryRun {
				modeBadge = "DRY-RUN (Safe Audit)"
			}
			rescueBadge := "STANDBY"
			if st.Rescue.Engaged {
				rescueBadge = fmt.Sprintf("ENGAGED (Reserved Cores: %v, Constrained: %d)",
					st.Rescue.ReservedCoreIndices, st.Rescue.ConstrainedProcesses)
			}
			fmt.Printf("Live Governor Engine Connected (PID %d via %s)\n", st.PID, env.SocketOrPipe)
			fmt.Printf("Execution Mode : %s | Policy: %s\n", strings.ToUpper(string(st.Mode)), modeBadge)
			fmt.Printf("Rescue Core    : %s\n", rescueBadge)
			fmt.Printf("Samples        : %d | Simulated: %d | Enforced: %d | Errors: %d\n",
				st.SamplesCollected, st.DecisionsSimulated, st.DecisionsEnforced, st.ActionErrors)
			if len(st.ActiveManaged) > 0 {
				fmt.Println("\nActively Managed Processes:")
				for _, m := range st.ActiveManaged {
					fmt.Printf("  - PID %-6d %-24s stage=%d cap=%.1f%% eco=%v rescue_pinned=%v\n",
						m.PID, m.Name, m.LadderStage+1, m.ActiveCPUCap, m.ActiveEco, m.RescuePinned)
				}
			}
			return
		}

		// No live daemon/GUI process found; report configured portable policy state.
		offline := map[string]any{
			"live_engine_attached": false,
			"mode":                 env.Mode,
			"config_path":          env.ConfigPath,
			"governor_enabled":     cfg.Governor.Enabled,
			"dry_run":              cfg.Governor.DryRun,
			"rescue_core_enabled":  cfg.Rescue.Enabled,
			"memory_guard_enabled": cfg.Memory.Enabled,
			"app_budgets_count":    len(cfg.Governor.AppBudgets),
		}
		if *asJSON {
			writeJSON(offline)
			return
		}
		fmt.Println("Live Governor Engine : Inactive (start `overtop` GUI or run `otop govern run`)")
		fmt.Printf("Configured Policy    : enabled=%v | dry_run=%v | high_cpu=%.1f%% (%ds)\n",
			cfg.Governor.Enabled, cfg.Governor.DryRun, cfg.Governor.HighCPUPercent, cfg.Governor.SustainedSeconds)
		fmt.Printf("Rescue Core          : enabled=%v (trigger %.1f%% -> release %.1f%%)\n",
			cfg.Rescue.Enabled, cfg.Rescue.TriggerCPUPercent, cfg.Rescue.ReleaseBelowPercent)
		fmt.Printf("Memory Guard         : enabled=%v (trigger %.1f%%)\n",
			cfg.Memory.Enabled, cfg.Memory.TriggerUsedPercent)
		fmt.Printf("Per-App Budgets      : %d configured rule(s)\n", len(cfg.Governor.AppBudgets))

	case "run":
		fs := flag.NewFlagSet("govern run", flag.ExitOnError)
		enforce := fs.Bool("enforce", false, "Override dry-run and actively enforce policies during this session")
		dur := fs.Duration("duration", 0, "Optional run duration (e.g. 10s, 5m); 0 runs until Ctrl+C")
		_ = fs.Parse(rest)

		if *enforce {
			cfg.Governor.DryRun = false
		}
		eng := engine.New(env, cfg, sampler, store)
		eng.SetTickCallback(func(ws *core.WorkspaceSnapshot, events []storage.GovernorEvent) {
			for _, ev := range events {
				fmt.Printf("[%s] %-14s PID=%-6d %-22s %-18s %s\n",
					ev.Timestamp.Format("15:04:05"), ev.Category, ev.PID,
					truncate(ev.ProcessName, 22), ev.Action, ev.Details)
			}
		})

		runCtx, cancel := context.WithCancel(context.Background())
		if *dur > 0 {
			runCtx, cancel = context.WithTimeout(context.Background(), *dur)
		}
		defer cancel()

		if err := eng.Start(runCtx, true); err != nil {
			fatalf("start portable governor engine: %v", err)
		}
		modeLabel := "DRY-RUN (safe audit)"
		if !cfg.Governor.DryRun {
			modeLabel = "ENFORCING"
		}
		fmt.Printf("OverTop Portable Governor active [%s] | IPC: %s\n", modeLabel, env.SocketOrPipe)
		fmt.Println("Monitoring system spikes, Rescue Core, Memory Guard, and App Budgets...")

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		select {
		case <-sigCh:
			fmt.Println("\nStopping Portable Governor...")
		case <-runCtx.Done():
		}
		eng.Stop()

	case "mode":
		if len(rest) < 1 {
			fatalf("usage: otop govern mode <dry-run|enforce>")
		}
		target := strings.ToLower(rest[0])
		var dry bool
		switch target {
		case "dry-run", "dryrun", "dry":
			dry = true
		case "enforce", "enforcing", "active":
			dry = false
		default:
			fatalf("invalid mode %q (expected dry-run or enforce)", rest[0])
		}

		cfg.Governor.DryRun = dry
		if err := portable.SaveConfig(env.ConfigPath, cfg); err != nil {
			fatalf("save config: %v", err)
		}
		// Notify live engine if running
		if _, err := engine.CallIPC(env.SocketOrPipe, engine.IPCRequest{Command: engine.CmdSetDryRun, DryRun: dry}, 500*time.Millisecond); err == nil {
			fmt.Printf("Updated config.toml and switched live Governor engine to dry_run=%v\n", dry)
		} else {
			_ = store.RecordEvent(context.Background(), storage.GovernorEvent{
				DryRun:      dry,
				Category:    "config",
				ProcessName: "otop",
				Action:      "set_mode",
				Details:     fmt.Sprintf("Configured dry_run=%v in %s", dry, env.ConfigPath),
			})
			fmt.Printf("Saved dry_run=%v to %s\n", dry, env.ConfigPath)
		}

	default:
		fatalf("unknown govern subcommand %q (expected: status, run, mode)", sub)
	}
}

func cmdAppLimit(env *portable.Environment, cfg portable.Config, args []string) {
	fs := flag.NewFlagSet("app-limit", flag.ExitOnError)
	cpuPct := fs.Float64("cpu", 0, "Shared max CPU percentage across all app processes")
	memMB := fs.Uint64("memory-mb", 0, "Shared max memory budget in MiB across all app processes")
	eco := fs.Bool("eco", false, "Enforce Efficiency Mode (EcoQoS / macOS E-Core) on background app processes")
	remove := fs.Bool("remove", false, "Remove budget rule for this app")
	_ = fs.Parse(reorderFlagsFirst(args))

	if fs.NArg() < 1 {
		fatalf("usage: otop app-limit <app-name> [--cpu 25] [--memory-mb 2048] [--eco] [--remove]")
	}
	appName := strings.TrimSpace(fs.Arg(0))

	if *remove {
		filtered := make([]portable.AppBudgetRule, 0, len(cfg.Governor.AppBudgets))
		for _, r := range cfg.Governor.AppBudgets {
			if !strings.EqualFold(r.AppMatch, appName) {
				filtered = append(filtered, r)
			}
		}
		cfg.Governor.AppBudgets = filtered
	} else {
		if *cpuPct <= 0 && *memMB == 0 && !*eco {
			fatalf("specify at least one budget constraint (--cpu, --memory-mb, or --eco)")
		}
		rule := portable.AppBudgetRule{
			AppMatch:       appName,
			MaxCPUPercent:  *cpuPct,
			MaxMemoryMB:    *memMB,
			EnforceEcoMode: *eco,
		}
		replaced := false
		for i := range cfg.Governor.AppBudgets {
			if strings.EqualFold(cfg.Governor.AppBudgets[i].AppMatch, appName) {
				cfg.Governor.AppBudgets[i] = rule
				replaced = true
				break
			}
		}
		if !replaced {
			cfg.Governor.AppBudgets = append(cfg.Governor.AppBudgets, rule)
		}
	}

	if err := portable.SaveConfig(env.ConfigPath, cfg); err != nil {
		fatalf("save config: %v", err)
	}
	_, _ = engine.CallIPC(env.SocketOrPipe, engine.IPCRequest{Command: engine.CmdReloadConfig}, 500*time.Millisecond)
	if *remove {
		fmt.Printf("Removed app budget rule for %q\n", appName)
	} else {
		fmt.Printf("Saved app budget for %q (cpu=%.1f%%, memory=%d MiB, eco=%v)\n", appName, *cpuPct, *memMB, *eco)
	}
}

func cmdEvents(ctx context.Context, env *portable.Environment, store *storage.Store, args []string) {
	fs := flag.NewFlagSet("events", flag.ExitOnError)
	limit := fs.Int("limit", 30, "Maximum events to show")
	asJSON := fs.Bool("json", false, "Emit JSON")
	_ = fs.Parse(args)

	var events []storage.GovernorEvent
	if resp, err := engine.CallIPC(env.SocketOrPipe, engine.IPCRequest{Command: engine.CmdListEvents, Limit: *limit}, 350*time.Millisecond); err == nil && resp != nil {
		events = resp.Events
	} else {
		var qErr error
		events, qErr = store.ListEvents(ctx, *limit)
		if qErr != nil {
			fatalf("query events: %v", qErr)
		}
	}

	if *asJSON {
		writeJSON(events)
		return
	}
	if len(events) == 0 {
		fmt.Println("No governor events recorded yet.")
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tMODE\tCATEGORY\tPID\tPROCESS\tACTION\tDETAILS")
	for _, ev := range events {
		mode := "ENFORCE"
		if ev.DryRun {
			mode = "DRY-RUN"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
			ev.Timestamp.Format("2006-01-02 15:04:05"), mode, ev.Category,
			ev.PID, truncate(ev.ProcessName, 20), ev.Action, ev.Details)
	}
	_ = tw.Flush()
}

func cmdSpikes(ctx context.Context, store *storage.Store, args []string) {
	fs := flag.NewFlagSet("spikes", flag.ExitOnError)
	minutes := fs.Int("minutes", 30, "Lookback window in minutes")
	atStr := fs.String("at", "", "Inspect culprits at specific RFC3339 timestamp or Unix ms")
	asJSON := fs.Bool("json", false, "Emit JSON")
	_ = fs.Parse(args)

	var targetTime time.Time
	if *atStr != "" {
		if ms, err := strconv.ParseInt(*atStr, 10, 64); err == nil {
			targetTime = time.UnixMilli(ms)
		} else if parsed, err := time.Parse(time.RFC3339, *atStr); err == nil {
			targetTime = parsed
		} else {
			fatalf("invalid --at timestamp %q (use RFC3339 or Unix milliseconds)", *atStr)
		}
	} else {
		since := time.Now().Add(-time.Duration(*minutes) * time.Minute)
		peak, err := store.Peak(ctx, since)
		if err != nil {
			fatalf("query peak: %v", err)
		}
		if peak == nil {
			fmt.Println("No historical samples recorded in this window yet.")
			return
		}
		targetTime = peak.Timestamp
		if !*asJSON {
			fmt.Printf("Peak System CPU Spike in last %d min: %.1f%% CPU | %.1f%% RAM at %s\n\n",
				*minutes, peak.CPUPercent, peak.MemPercent, peak.Timestamp.Format("2006-01-02 15:04:05"))
		}
	}

	culprits, err := store.AttributeSpike(ctx, targetTime, 4*time.Second)
	if err != nil {
		fatalf("attribute spike: %v", err)
	}
	if *asJSON {
		writeJSON(culprits)
		return
	}
	if len(culprits) == 0 {
		fmt.Printf("No culprit processes above recording threshold near %s\n", targetTime.Format(time.RFC3339))
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PID\tPROCESS\tAPP\tPEAK CPU %\tPEAK MEMORY\tPEAK I/O")
	for _, c := range culprits {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%.1f%%\t%s\t%s/s\n",
			c.PID, truncate(c.Name, 24), truncate(c.AppName, 20),
			c.CPUPercent, formatBytes(c.WorkingSetBytes), formatBytes(uint64(c.IOBytesPerSec)))
	}
	_ = tw.Flush()
}
