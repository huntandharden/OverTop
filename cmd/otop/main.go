package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/huntandharden/OverTop/internal/version"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/engine"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/platform"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/storage"
)

var Version = version.Current

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}

	sub := os.Args[1]
	args := os.Args[2:]

	if os.Getenv("OVERTOP_READONLY") == "1" && mutatingCLI[sub] {
		fatalf("%q changes system state and is disabled in read-only forensic mode (OVERTOP_READONLY=1)", sub)
	}

	switch sub {
	case "version", "--version", "-v":
		fmt.Printf("otop (OverTop CLI) %s\n", Version)
		return
	case "help", "--help", "-h":
		printUsage()
		return
	}

	env, err := portable.Resolve(false, "")
	if err != nil {
		fatalf("resolve environment: %v", err)
	}
	cfg, err := portable.LoadOrInitConfig(env.ConfigPath)
	if err != nil {
		fatalf("load config: %v", err)
	}

	store, err := storage.Open(env.DatabasePath)
	if err != nil {
		fatalf("open portable history db: %v", err)
	}
	defer store.Close()

	prov := platform.New()
	defer prov.Close()

	sampler := core.NewSampler(prov, store, cfg.Sampling.RingBufferPoints)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	switch sub {
	case "status", "env":
		cmdStatus(ctx, env, cfg, sampler)
	case "list", "ps":
		cmdList(ctx, sampler, args)
	case "top":
		cmdTop(env, cfg, sampler, args)
	case "info", "inspect":
		cmdInfo(ctx, sampler, args)
	case "cores":
		cmdCores(ctx, sampler, args)
	case "ports":
		cmdPorts(ctx, prov, args)
	case "free-port":
		cmdFreePort(ctx, prov, store, args)
	case "sensors":
		cmdSensors(ctx, prov, args)
	case "hw", "hardware":
		cmdHardware(ctx, prov, args)
	case "startup":
		cmdStartup(ctx, prov, store, args)
	case "services", "service-list":
		cmdServices(ctx, prov, store, args)
	case "apps":
		cmdApps(ctx, prov, args)
	case "docker":
		cmdDocker(ctx, args)
	case "procmon":
		cmdProcmon(prov, args)
	case "forensics":
		cmdForensics(ctx, prov, args)
	case "find-handle", "handle":
		cmdFindHandle(ctx, prov, args)
	case "close-handle":
		cmdCloseHandle(prov, store, args)
	case "strings":
		cmdStrings(ctx, prov, args)
	case "hexdump":
		cmdHexDump(prov, args)
	case "verify":
		cmdVerifySig(ctx, prov, args)
	case "risk-scan":
		cmdRiskScan(ctx, prov, args)
	case "clean-ram":
		cmdCleanRAM(ctx, prov, store)
	case "users":
		cmdUsers(ctx, prov, args)
	case "tasks":
		cmdTasks(ctx, prov, args)
	case "scan":
		cmdScan(args)
	case "reputation":
		cmdReputation(ctx, prov, store, args)
	case "export":
		cmdExport(ctx, env, prov, store, args)
	case "triage":
		cmdTriage(ctx, env, prov, args)
	case "detect":
		cmdDetect(ctx, env, prov, args)
	case "snapshot":
		cmdSnapshot(ctx, prov, args)
	case "kill":
		cmdKill(prov, store, args)
	case "suspend":
		cmdSimpleAction("suspend", prov.SuspendProcess, store, args)
	case "resume":
		cmdSimpleAction("resume", prov.ResumeProcess, store, args)
	case "trim":
		cmdSimpleAction("trim", prov.TrimWorkingSet, store, args)
	case "eco":
		cmdEco(prov, store, args)
	case "priority":
		cmdPriority(prov, store, args)
	case "affinity":
		cmdAffinity(prov, store, args)
	case "limit":
		cmdLimit(prov, store, args)
	case "govern", "governor":
		cmdGovern(env, cfg, sampler, store, args)
	case "app-limit":
		cmdAppLimit(env, cfg, args)
	case "events":
		cmdEvents(ctx, env, store, args)
	case "spikes", "spike":
		cmdSpikes(ctx, store, args)
	case "config":
		cmdConfig(env, cfg, args)
	case "ai":
		cmdAI(ctx, cfg, sampler, store, args)
	case "mcp":
		cmdMCP(env, sampler, store, args)
	case "service":
		cmdServiceHost(env, cfg, sampler, store, args)
	case "integration":
		cmdIntegration(args)
	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand %q\n\n", sub)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`OverTop CLI (otop) — Portable Cross-Platform Task Manager & Resource Governor

Usage:
  otop <command> [flags]

Inspection & Telemetry:
  status                         Show portable runtime status, paths, and live system summary
  top [--sort cpu|mem|io] [--apps] [--filter text]
                                 Interactive live terminal resource dashboard
  list [--sort cpu|mem|io|pid|name] [--limit 25] [--filter text] [--apps] [--tree] [--json]
  info <pid|name> [--json]       Deep inspect threads, wait chains, modules, memory maps & handles
  cores [--json]                 Show per-core CPU utilization, clocks, and P/E-core topology
  ports [--json]                 Show active listening TCP/UDP ports and owning processes
  startup [list|enable|disable]  Inspect and toggle Windows/macOS startup items
  services [list|start|stop]     Inspect and control Windows SCM / macOS launchd services
  apps [--filter text] [--json]  List installed desktop applications
  docker [ps|compose|logs]       Zero-CLI Docker container, Compose & log monitor
  users [--json]                 Show active user login sessions and per-user resource usage
  tasks [--json]                 List OS Scheduled Tasks / launchd jobs
  sensors [--json]               Read thermal, fan, clock, battery, and power sensors
  hw [--json]                    Show CPU, SoC/Board, RAM, Disk, and GPU hardware inventory

Procmon, Process Explorer & Process Hacker Forensics:
  procmon [--duration 15s] [--process name] [--path text]
                                 Real-time Process, FileSystem, Registry & Network stream
  forensics <pid> [--json]       PEB command line, CWD, Env vars, SHA-256, Signature, Mitigations & RWX
  find-handle <query> [--json]   Global "Find Handle or DLL" across all processes
  close-handle <pid> <0xHANDLE>  Force-close a locked file/mutant handle inside a process
  strings <pid> [--filter text]  Scan live process virtual memory for ASCII & UTF-16 strings
  hexdump <pid> <0xADDR>         Inspect raw virtual memory hex + ASCII dump
  verify <file-or-pid>           Verify Authenticode / CodeSign digital signature
  risk-scan [--json]             Scan for masquerading, temp execution & RWX memory injection
  clean-ram                      Bulk working-set RAM cleaner across background processes

Detection & Forensics:
  detect [--json]                MITRE-tagged behavior findings (built-in and Sigma rules from <data>/rules)
  snapshot save <file> | diff <file> [--json]
                                 Save system state and compare it with the current state
  triage collect <dir> | verify <dir>
                                 Write an evidence bundle with SHA-256 manifest, or verify one
  scan <rules.json|rules.yar> <file>...
                                 Scan files with the YARA-subset rule engine
  reputation <pid|path> [--online]
                                 Hash reputation (local; --online sends only the hash)
  export <detections|audit> --to <file|http(s)://...|syslog+udp://...> [--format ecs|ocsf]

Process Control & Resource Governing:
  kill <pid> [--tree]            Terminate a process (and optionally its child tree)
  suspend <pid>                  Suspend process execution
  resume <pid>                   Resume suspended process
  priority <pid> <idle|below_normal|normal|above_normal|high>
  affinity <pid> <0xHEX|0,1,2>   Pin process to specific CPU cores / QoS partition
  eco <pid> [on|off]             Toggle Efficiency Mode (Windows EcoQoS / macOS E-Core BG QoS)
  limit <pid> --cpu <pct>        Enforce hard CPU cap until interrupted (Ctrl+C)
  trim <pid>                     Trim process working set / lower memory footprint priority
  free-port <port>               Terminate the process listening on the specified port

Background Governor, Spike History & Configuration:
  govern status [--json]         Show live or configured Governor, Rescue Core & active rules
  govern run [--enforce] [--duration 30s]
                                 Run portable in-process Governor loop & local IPC server
  govern mode <dry-run|enforce>  Switch Governor between safe dry-run audit and active enforcement
  app-limit <app> [--cpu 25] [--memory-mb 2048] [--eco] [--remove]
                                 Configure shared per-application resource budgets
  events [--limit 30] [--json]   Inspect Governor audit event log from portable SQLite
  spikes [--minutes 30] [--at <RFC3339|ms>] [--json]
                                 Attribute historical CPU/RAM spikes to exact culprit processes
  config <show|check|apply>      Display, validate, or hot-reload config.toml

AI Diagnostics & Model Context Protocol (MCP):
  ai explain <pid|name>          Privacy-masked AI analysis of a specific process & wait chains
  ai advise                      Privacy-masked AI diagnosis of system bottlenecks & rules
  mcp [--allow-control]          Start local stdio MCP server for AI assistants

Optional System Installation & Integration (Not required for Portable Mode):
  service <status|install|uninstall>
                                 Manage optional Windows Service / macOS LaunchDaemon
  integration taskmgr <status|enable|disable>
                                 Toggle optional Windows Ctrl+Shift+Esc Task Manager replacement`)
}

func cmdStatus(ctx context.Context, env *portable.Environment, cfg portable.Config, sampler *core.Sampler) {
	ws, err := sampler.CollectPrimed(ctx, 180*time.Millisecond)
	if err != nil {
		fatalf("sample system: %v", err)
	}
	sys := ws.System
	fmt.Printf("OverTop (%s) — Backend: %s\n", Version, sampler.Provider().Name())
	fmt.Printf("Mode         : %s (Elevated: %v)\n", strings.ToUpper(string(env.Mode)), env.IsElevated)
	fmt.Printf("Data Dir     : %s\n", env.DataDir)
	fmt.Printf("Config       : %s (Governor: enabled=%v, dry_run=%v)\n", env.ConfigPath, cfg.Governor.Enabled, cfg.Governor.DryRun)
	fmt.Printf("History DB   : %s\n", env.DatabasePath)
	fmt.Println(strings.Repeat("-", 68))
	fmt.Printf("Host         : %s (%s/%s) | Uptime: %s\n", sys.Hostname, sys.OS, sys.Arch, formatDuration(sys.UptimeSeconds))
	fmt.Printf("CPU Usage    : %.1f%% across %d logical cores\n", sys.CPUTotalPercent, len(sys.Cores))
	fmt.Printf("Memory       : %s / %s (%.1f%%) | Pressure: %s\n",
		formatBytes(sys.Memory.UsedBytes), formatBytes(sys.Memory.TotalBytes), sys.Memory.UsedPercent, sys.Memory.PressureLevel)
	fmt.Printf("Disk I/O     : Read %s/s | Write %s/s\n",
		formatBytes(uint64(sys.Disk.ReadBytesPerSec)), formatBytes(uint64(sys.Disk.WriteBytesPerSec)))
	fmt.Printf("Network I/O  : RX %s/s | TX %s/s\n",
		formatBytes(uint64(sys.Network.RxBytesPerSec)), formatBytes(uint64(sys.Network.TxBytesPerSec)))
	for _, g := range sys.GPUs {
		fmt.Printf("GPU #%d       : %s (%s) | VRAM: %s\n", g.Index, g.Name, g.Vendor, formatBytes(g.VRAMTotalBytes))
	}
	fmt.Printf("Processes    : %d total (%d app groups)\n", len(ws.Processes), len(ws.Apps))
}

func cmdList(ctx context.Context, sampler *core.Sampler, args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	sortBy := fs.String("sort", "cpu", "Sort field: cpu, mem, io, pid, name")
	limit := fs.Int("limit", 30, "Maximum rows to display")
	filter := fs.String("filter", "", "Substring filter")
	appsMode := fs.Bool("apps", false, "Group processes by application")
	treeMode := fs.Bool("tree", false, "Display hierarchical process tree")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	_ = fs.Parse(args)

	ws, err := sampler.CollectPrimed(ctx, 200*time.Millisecond)
	if err != nil {
		fatalf("collect processes: %v", err)
	}

	if *appsMode {
		apps := ws.Apps
		if *limit > 0 && len(apps) > *limit {
			apps = apps[:*limit]
		}
		if *asJSON {
			writeJSON(apps)
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "APPLICATION\tPROCS\tTHREADS\tCPU %\tMEMORY\tI/O RATE\tECO")
		for _, a := range apps {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%.1f%%\t%s\t%s/s\t%d\n",
				truncate(a.AppName, 32), a.ProcessCount, a.ThreadCount,
				a.TotalCPUPercent, formatBytes(a.TotalMemBytes), formatBytes(uint64(a.TotalIOBPS)), a.EcoProcessCount)
		}
		_ = tw.Flush()
		return
	}

	if *treeMode {
		if *asJSON {
			writeJSON(ws.EnsureTree())
			return
		}
		printed := 0
		var walk func(nodes []*core.ProcessTreeNode, prefix string)
		walk = func(nodes []*core.ProcessTreeNode, prefix string) {
			for i, n := range nodes {
				if *limit > 0 && printed >= *limit {
					return
				}
				connector := "├─ "
				nextPrefix := prefix + "│  "
				if i == len(nodes)-1 {
					connector = "└─ "
					nextPrefix = prefix + "   "
				}
				fmt.Printf("%s%s[%d] %s  (CPU: %.1f%% | Mem: %s)\n",
					prefix, connector, n.Process.PID, n.Process.Name, n.Process.CPUPercent, formatBytes(n.Process.WorkingSetBytes))
				printed++
				walk(n.Children, nextPrefix)
			}
		}
		walk(ws.EnsureTree(), "")
		return
	}

	procs := core.FilterProcesses(ws.Processes, *filter)
	core.SortProcesses(procs, core.SortField(strings.ToLower(*sortBy)))
	if *limit > 0 && len(procs) > *limit {
		procs = procs[:*limit]
	}

	if *asJSON {
		writeJSON(procs)
		return
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PID\tPPID\tNAME\tAPP\tCPU %\tMEMORY\tTHREADS\tPRIORITY\tECO")
	for _, p := range procs {
		eco := "-"
		if p.IsEcoMode {
			eco = "ECO"
		}
		fmt.Fprintf(tw, "%d\t%d\t%s\t%s\t%.1f%%\t%s\t%d\t%s\t%s\n",
			p.PID, p.PPID, truncate(p.Name, 26), truncate(p.AppName, 20),
			p.CPUPercent, formatBytes(p.WorkingSetBytes), p.ThreadCount, p.Priority, eco)
	}
	_ = tw.Flush()
}

func cmdInfo(ctx context.Context, sampler *core.Sampler, args []string) {
	fs := flag.NewFlagSet("info", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Emit JSON")
	_ = fs.Parse(reorderFlagsFirst(args))
	if fs.NArg() < 1 {
		fatalf("usage: otop info <pid|name> [--json]")
	}
	target := fs.Arg(0)

	var pid uint32
	if parsed, err := strconv.ParseUint(target, 10, 32); err == nil {
		pid = uint32(parsed)
	} else {
		procs, err := sampler.Provider().ListProcesses(ctx)
		if err != nil {
			fatalf("list processes: %v", err)
		}
		q := strings.ToLower(target)
		for _, p := range procs {
			if strings.ToLower(p.Name) == q || strings.Contains(strings.ToLower(p.Name), q) {
				pid = p.PID
				break
			}
		}
		if pid == 0 {
			fatalf("no running process matching %q", target)
		}
	}

	ins, err := sampler.Provider().InspectProcess(ctx, pid)
	if err != nil {
		fatalf("inspect PID %d: %v", pid, err)
	}
	if *asJSON {
		writeJSON(ins)
		return
	}

	fmt.Printf("Process Inspection — PID %d (%s)\n", ins.PID, ins.Name)
	fmt.Printf("Executable   : %s\n", ins.ExePath)
	if ins.InspectNote != "" {
		fmt.Printf("Access Note  : %s\n", ins.InspectNote)
	}
	fmt.Printf("Threads      : %d | Modules: %d | Memory Regions: %d | Open Handles/FDs: %d\n",
		len(ins.Threads), len(ins.Modules), len(ins.MemoryRegions), len(ins.Handles))

	if len(ins.WaitChains) > 0 {
		fmt.Println("\nBlocked Threads / Wait Chains:")
		for _, wc := range ins.WaitChains {
			fmt.Printf("  - TID %d: %s\n", wc.TID, wc.Summary)
		}
	}
	if len(ins.Privileges) > 0 {
		fmt.Println("\nSecurity Claims / Privileges:")
		for _, pr := range ins.Privileges {
			fmt.Printf("  - %-36s (enabled=%v)\n", pr.Name, pr.Enabled)
		}
	}
	if len(ins.Modules) > 0 {
		fmt.Println("\nTop Loaded Modules:")
		limit := 10
		if len(ins.Modules) < limit {
			limit = len(ins.Modules)
		}
		for _, m := range ins.Modules[:limit] {
			fmt.Printf("  - %-16s %-28s %s\n", m.BaseAddress, truncate(m.Name, 28), formatBytes(m.SizeBytes))
		}
	}
}

func cmdCores(ctx context.Context, sampler *core.Sampler, args []string) {
	fs := flag.NewFlagSet("cores", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Emit JSON")
	_ = fs.Parse(args)

	ws, err := sampler.CollectPrimed(ctx, 200*time.Millisecond)
	if err != nil {
		fatalf("sample cores: %v", err)
	}
	if *asJSON {
		writeJSON(ws.System.Cores)
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CORE\tTYPE\tTOTAL %\tUSER %\tKERNEL %\tCLOCK")
	for _, c := range ws.System.Cores {
		kind := "P-Core"
		if c.IsEfficiency {
			kind = "E-Core"
		}
		clk := "-"
		if c.FrequencyMHz > 0 {
			clk = fmt.Sprintf("%d MHz", c.FrequencyMHz)
		}
		fmt.Fprintf(tw, "#%d\t%s\t%.1f%%\t%.1f%%\t%.1f%%\t%s\n",
			c.Index, kind, c.UsagePercent, c.UserPercent, c.KernelPercent, clk)
	}
	_ = tw.Flush()
}

func cmdPorts(ctx context.Context, prov hal.Provider, args []string) {
	fs := flag.NewFlagSet("ports", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Emit JSON")
	listenOnly := fs.Bool("listen", true, "Show listening ports only")
	_ = fs.Parse(args)

	ports, err := prov.ListPorts(ctx)
	if err != nil {
		fatalf("list ports: %v", err)
	}
	if *listenOnly {
		filtered := make([]hal.PortBinding, 0, len(ports))
		for _, pb := range ports {
			if pb.State == "LISTEN" {
				filtered = append(filtered, pb)
			}
		}
		ports = filtered
	}
	if *asJSON {
		writeJSON(ports)
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PROTO\tLOCAL ADDRESS\tPORT\tSTATE\tPID\tPROCESS")
	for _, pb := range ports {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%d\t%s\n",
			pb.Protocol, pb.LocalIP, pb.LocalPort, pb.State, pb.PID, pb.Process)
	}
	_ = tw.Flush()
}

func cmdFreePort(ctx context.Context, prov hal.Provider, store *storage.Store, args []string) {
	if len(args) < 1 {
		fatalf("usage: otop free-port <port>")
	}
	port64, err := strconv.ParseUint(args[0], 10, 16)
	if err != nil || port64 == 0 {
		fatalf("invalid port %q", args[0])
	}
	targetPort := uint16(port64)

	ports, err := prov.ListPorts(ctx)
	if err != nil {
		fatalf("list ports: %v", err)
	}
	killed := make(map[uint32]bool)
	for _, pb := range ports {
		if pb.LocalPort == targetPort && pb.PID > 4 && !killed[pb.PID] {
			if err := prov.KillProcess(pb.PID, false); err != nil {
				fatalf("terminate PID %d (%s) on port %d: %v", pb.PID, pb.Process, targetPort, err)
			}
			killed[pb.PID] = true
			_ = store.RecordEvent(ctx, storage.GovernorEvent{
				Category:    "manual",
				PID:         pb.PID,
				ProcessName: pb.Process,
				Action:      "free-port",
				Details:     fmt.Sprintf("Freed port %d (%s)", targetPort, pb.Protocol),
			})
			fmt.Printf("Freed port %d by terminating PID %d (%s)\n", targetPort, pb.PID, pb.Process)
		}
	}
	if len(killed) == 0 {
		fmt.Printf("No active user process found binding port %d\n", targetPort)
	}
}

func cmdSensors(ctx context.Context, prov hal.Provider, args []string) {
	fs := flag.NewFlagSet("sensors", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Emit JSON")
	_ = fs.Parse(args)

	readings, err := prov.ReadSensors(ctx)
	if err != nil {
		fatalf("read sensors: %v", err)
	}
	if *asJSON {
		writeJSON(readings)
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CATEGORY\tSENSOR\tVALUE")
	for _, r := range readings {
		fmt.Fprintf(tw, "%s\t%s\t%.1f %s\n", r.Category, r.Name, r.Value, r.Unit)
	}
	_ = tw.Flush()
}

func cmdHardware(ctx context.Context, prov hal.Provider, args []string) {
	fs := flag.NewFlagSet("hw", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Emit JSON")
	_ = fs.Parse(args)

	hw, err := prov.HardwareInfo(ctx)
	if err != nil {
		fatalf("hardware info: %v", err)
	}
	if *asJSON {
		writeJSON(hw)
		return
	}
	fmt.Printf("CPU          : %s (%s)\n", hw.CPUModel, hw.CPUVendor)
	fmt.Printf("Topology     : %d logical (%d P-Cores, %d E-Cores)\n", hw.LogicalCores, hw.PerformanceCores, hw.EfficiencyCores)
	fmt.Printf("Board / SoC  : %s\n", hw.BoardOrSoC)
	fmt.Printf("Memory       : %s\n", formatBytes(hw.TotalRAMBytes))
	for _, g := range hw.GPUs {
		fmt.Printf("GPU #%d       : %s (%s, VRAM %s)\n", g.Index, g.Name, g.Vendor, formatBytes(g.VRAMTotalBytes))
	}
	for _, d := range hw.Disks {
		fmt.Printf("Storage      : %s (%s) — %s free of %s [%s]\n",
			d.MountOrDrive, d.Filesystem, formatBytes(d.FreeBytes), formatBytes(d.TotalBytes), d.HealthStatus)
	}
}

func cmdKill(prov hal.Provider, store *storage.Store, args []string) {
	fs := flag.NewFlagSet("kill", flag.ExitOnError)
	tree := fs.Bool("tree", false, "Terminate process subtree")
	_ = fs.Parse(reorderFlagsFirst(args))
	if fs.NArg() < 1 {
		fatalf("usage: otop kill <pid> [--tree]")
	}
	pid := mustParsePID(fs.Arg(0))
	if err := prov.KillProcess(pid, *tree); err != nil {
		fatalf("kill PID %d: %v", pid, err)
	}
	_ = store.RecordEvent(context.Background(), storage.GovernorEvent{
		Category: "manual",
		PID:      pid,
		Action:   "kill",
		Details:  fmt.Sprintf("tree=%v", *tree),
	})
	fmt.Printf("Terminated PID %d (tree=%v)\n", pid, *tree)
}

func cmdSimpleAction(name string, fn func(uint32) error, store *storage.Store, args []string) {
	if len(args) < 1 {
		fatalf("usage: otop %s <pid>", name)
	}
	pid := mustParsePID(args[0])
	if err := fn(pid); err != nil {
		fatalf("%s PID %d: %v", name, pid, err)
	}
	_ = store.RecordEvent(context.Background(), storage.GovernorEvent{
		Category: "manual",
		PID:      pid,
		Action:   name,
	})
	fmt.Printf("Action %q applied to PID %d\n", name, pid)
}

func cmdEco(prov hal.Provider, store *storage.Store, args []string) {
	if len(args) < 1 {
		fatalf("usage: otop eco <pid> [on|off]")
	}
	pid := mustParsePID(args[0])
	enable := true
	if len(args) >= 2 && strings.EqualFold(args[1], "off") {
		enable = false
	}
	if err := prov.SetEcoMode(pid, enable); err != nil {
		fatalf("set eco mode on PID %d: %v", pid, err)
	}
	_ = store.RecordEvent(context.Background(), storage.GovernorEvent{
		Category: "manual",
		PID:      pid,
		Action:   "eco_qos",
		Details:  fmt.Sprintf("enabled=%v", enable),
	})
	fmt.Printf("Efficiency Mode set to %v for PID %d\n", enable, pid)
}

func cmdPriority(prov hal.Provider, store *storage.Store, args []string) {
	if len(args) < 2 {
		fatalf("usage: otop priority <pid> <idle|below_normal|normal|above_normal|high>")
	}
	pid := mustParsePID(args[0])
	class := hal.PriorityClass(strings.ToLower(args[1]))
	if err := prov.SetPriority(pid, class); err != nil {
		fatalf("set priority on PID %d: %v", pid, err)
	}
	_ = store.RecordEvent(context.Background(), storage.GovernorEvent{
		Category: "manual",
		PID:      pid,
		Action:   "priority",
		Details:  string(class),
	})
	fmt.Printf("Priority set to %s for PID %d\n", class, pid)
}

func cmdLimit(prov hal.Provider, store *storage.Store, args []string) {
	fs := flag.NewFlagSet("limit", flag.ExitOnError)
	cpuPct := fs.Float64("cpu", 25.0, "Hard CPU cap percentage (1..100)")
	_ = fs.Parse(reorderFlagsFirst(args))
	if fs.NArg() < 1 {
		fatalf("usage: otop limit <pid> --cpu <percent>")
	}
	pid := mustParsePID(fs.Arg(0))
	if err := prov.SetCPUCap(pid, *cpuPct); err != nil {
		fatalf("apply CPU cap to PID %d: %v", pid, err)
	}
	_ = store.RecordEvent(context.Background(), storage.GovernorEvent{
		Category: "manual",
		PID:      pid,
		Action:   "cpu_cap",
		Details:  fmt.Sprintf("%.1f%%", *cpuPct),
	})
	fmt.Printf("Hard CPU cap %.1f%% active on PID %d. Press Ctrl+C to release...\n", *cpuPct, pid)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	_ = prov.ClearCPUCap(pid)
	fmt.Printf("\nReleased CPU cap on PID %d\n", pid)
}

func cmdConfig(env *portable.Environment, cfg portable.Config, args []string) {
	sub := "show"
	if len(args) > 0 {
		sub = strings.ToLower(args[0])
	}
	switch sub {
	case "show":
		raw, err := os.ReadFile(env.ConfigPath)
		if err != nil {
			writeJSON(cfg)
			return
		}
		fmt.Printf("# Path: %s\n%s", env.ConfigPath, string(raw))
	case "check":
		validated, err := portable.LoadOrInitConfig(env.ConfigPath)
		if err != nil {
			fatalf("config validation failed: %v", err)
		}
		fmt.Printf("Config OK: %s (governor=%v, dry_run=%v, ladder_stages=%d, app_budgets=%d)\n",
			env.ConfigPath, validated.Governor.Enabled, validated.Governor.DryRun,
			len(validated.Governor.Ladder), len(validated.Governor.AppBudgets))
	case "apply", "reload":
		if _, err := portable.LoadOrInitConfig(env.ConfigPath); err != nil {
			fatalf("config validation failed: %v", err)
		}
		if _, err := engine.CallIPC(env.SocketOrPipe, engine.IPCRequest{Command: engine.CmdReloadConfig}, 800*time.Millisecond); err == nil {
			fmt.Printf("Reloaded %s into live OverTop Governor engine\n", env.ConfigPath)
		} else {
			fmt.Printf("Config validated at %s (no external live engine attached; changes apply on next launch)\n", env.ConfigPath)
		}
	default:
		fatalf("unknown config subcommand %q (expected: show, check, apply)", sub)
	}
}

func mustParsePID(s string) uint32 {
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 {
		fatalf("invalid PID %q", s)
	}
	return uint32(v)
}

func reorderFlagsFirst(args []string) []string {
	var flagsPart, posPart []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagsPart = append(flagsPart, a)
			if !strings.Contains(a, "=") && a != "--tree" && a != "--json" && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				flagsPart = append(flagsPart, args[i+1])
				i++
			}
		} else {
			posPart = append(posPart, a)
		}
	}
	return append(flagsPart, posPart...)
}

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func formatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func formatDuration(sec uint64) string {
	d := sec / 86400
	h := (sec % 86400) / 3600
	m := (sec % 3600) / 60
	if d > 0 {
		return fmt.Sprintf("%dd %dh %dm", d, h, m)
	}
	return fmt.Sprintf("%dh %dm", h, m)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "otop error: "+format+"\n", args...)
	os.Exit(1)
}

// mutatingCLI lists subcommands that change system state; OVERTOP_READONLY=1 blocks them.
var mutatingCLI = map[string]bool{
	"kill": true, "suspend": true, "resume": true, "trim": true, "eco": true, "priority": true,
	"affinity": true, "limit": true, "free-port": true, "close-handle": true, "clean-ram": true,
	"govern": true, "governor": true, "app-limit": true, "service": true, "integration": true, "config": true,
}
