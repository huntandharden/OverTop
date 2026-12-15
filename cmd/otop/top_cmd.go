package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/portable"
)

func cmdTop(env *portable.Environment, cfg portable.Config, sampler *core.Sampler, args []string) {
	fs := flag.NewFlagSet("top", flag.ExitOnError)
	sortBy := fs.String("sort", "cpu", "Sort by: cpu, mem, io, pid, name")
	interval := fs.Duration("interval", time.Second, "Refresh interval (e.g. 1s, 500ms)")
	rows := fs.Int("rows", 22, "Number of process/app rows")
	appsMode := fs.Bool("apps", false, "Group view by logical application")
	filter := fs.String("filter", "", "Filter process or app name")
	iterations := fs.Int("iterations", 0, "Stop after N frames (0 = run until Ctrl+C)")
	_ = fs.Parse(args)

	if *interval < 200*time.Millisecond {
		*interval = 200 * time.Millisecond
	}
	enableVirtualTerminal()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	_, _ = sampler.Collect(ctx)
	time.Sleep(150 * time.Millisecond)

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	frame := 0
	for {
		ws, err := sampler.Collect(ctx)
		if err == nil && ws != nil {
			renderTopFrame(env, cfg, ws, core.SortField(strings.ToLower(*sortBy)), *rows, *appsMode, *filter)
		}
		frame++
		if *iterations > 0 && frame >= *iterations {
			return
		}
		select {
		case <-sigCh:
			fmt.Print("\x1b[0m\n")
			return
		case <-ticker.C:
		}
	}
}

func renderTopFrame(
	env *portable.Environment,
	cfg portable.Config,
	ws *core.WorkspaceSnapshot,
	sortField core.SortField,
	maxRows int,
	appsMode bool,
	filter string,
) {
	sys := ws.System
	var b strings.Builder
	b.WriteString("\x1b[H\x1b[2J")

	govMode := "ENFORCING"
	if cfg.Governor.DryRun {
		govMode = "DRY-RUN"
	}
	b.WriteString(fmt.Sprintf("\x1b[1;36mOverTop (otop top)\x1b[0m  Mode: \x1b[1;33m%s\x1b[0m | Governor: \x1b[1;32m%s\x1b[0m | Host: %s (%s/%s) | %s\n",
		strings.ToUpper(string(env.Mode)), govMode, sys.Hostname, sys.OS, sys.Arch, sys.Timestamp.Format("15:04:05")))

	b.WriteString(fmt.Sprintf("CPU  [%s] %5.1f%% (%d cores)   Disk R: %-10s W: %-10s\n",
		asciiBar(sys.CPUTotalPercent, 26), sys.CPUTotalPercent, len(sys.Cores),
		formatBytes(uint64(sys.Disk.ReadBytesPerSec))+"/s", formatBytes(uint64(sys.Disk.WriteBytesPerSec))+"/s"))

	b.WriteString(fmt.Sprintf("RAM  [%s] %5.1f%% (%s / %s, %s)   Net RX: %-10s TX: %-10s\n",
		asciiBar(sys.Memory.UsedPercent, 26), sys.Memory.UsedPercent,
		formatBytes(sys.Memory.UsedBytes), formatBytes(sys.Memory.TotalBytes), sys.Memory.PressureLevel,
		formatBytes(uint64(sys.Network.RxBytesPerSec))+"/s", formatBytes(uint64(sys.Network.TxBytesPerSec))+"/s"))

	if len(sys.GPUs) > 0 {
		g := sys.GPUs[0]
		b.WriteString(fmt.Sprintf("GPU  %-42s VRAM: %s   Procs: %d (%d apps)\n",
			truncate(g.Name, 42), formatBytes(g.VRAMTotalBytes), len(ws.Processes), len(ws.Apps)))
	}
	b.WriteString(strings.Repeat("─", 96) + "\n")

	if appsMode {
		b.WriteString(fmt.Sprintf("\x1b[1;37m%-28s %7s %8s %8s %12s %14s %6s\x1b[0m\n",
			"APPLICATION", "PROCS", "THREADS", "CPU %", "MEMORY", "DISK I/O", "ECO"))
		count := 0
		for _, a := range ws.Apps {
			if filter != "" && !strings.Contains(strings.ToLower(a.AppName), strings.ToLower(filter)) {
				continue
			}
			if count >= maxRows {
				break
			}
			b.WriteString(fmt.Sprintf("%-28s %7d %8d %7.1f%% %12s %14s %6d\n",
				truncate(a.AppName, 28), a.ProcessCount, a.ThreadCount,
				a.TotalCPUPercent, formatBytes(a.TotalMemBytes), formatBytes(uint64(a.TotalIOBPS))+"/s", a.EcoProcessCount))
			count++
		}
	} else {
		procs := core.FilterProcesses(ws.Processes, filter)
		core.SortProcesses(procs, sortField)
		b.WriteString(fmt.Sprintf("\x1b[1;37m%-7s %-24s %-18s %8s %12s %8s %-12s %-4s\x1b[0m\n",
			"PID", "PROCESS", "APP", "CPU %", "MEMORY", "THREADS", "PRIORITY", "ECO"))
		limit := maxRows
		if len(procs) < limit {
			limit = len(procs)
		}
		for i := 0; i < limit; i++ {
			p := procs[i]
			eco := ""
			if p.IsEcoMode {
				eco = "ECO"
			}
			b.WriteString(fmt.Sprintf("%-7d %-24s %-18s %7.1f%% %12s %8d %-12s %-4s\n",
				p.PID, truncate(p.Name, 24), truncate(p.AppName, 18),
				p.CPUPercent, formatBytes(p.WorkingSetBytes), p.ThreadCount, p.Priority, eco))
		}
	}

	b.WriteString(strings.Repeat("─", 96) + "\n")
	b.WriteString("Press Ctrl+C to exit | Flags: --sort cpu|mem|io|pid|name  --apps  --filter <query>\n")
	fmt.Print(b.String())
}

func asciiBar(pct float64, width int) string {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := int((pct / 100.0) * float64(width))
	if filled > width {
		filled = width
	}
	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}
