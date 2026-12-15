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

	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/procmon"
	"github.com/huntandharden/OverTop/internal/storage"
	"github.com/huntandharden/OverTop/internal/toolkit"
)

func cmdProcmon(prov hal.Provider, args []string) {
	fs := flag.NewFlagSet("procmon", flag.ExitOnError)
	dur := fs.Duration("duration", 0, "Capture duration (e.g. 10s); 0 streams until Ctrl+C")
	procFilter := fs.String("process", "", "Include only matching process name")
	pathFilter := fs.String("path", "", "Include only matching path/endpoint")
	noFS := fs.Bool("no-fs", false, "Hide FileSystem events")
	noReg := fs.Bool("no-reg", false, "Hide Registry/Plist events")
	noNet := fs.Bool("no-net", false, "Hide Network events")
	asJSON := fs.Bool("json", false, "Emit JSON lines")
	_ = fs.Parse(args)

	mon := procmon.NewMonitor(prov, 8000)
	flt := procmon.DefaultFilterConfig()
	flt.ShowFileSystem = !*noFS
	flt.ShowRegistry = !*noReg
	flt.ShowNetwork = !*noNet
	if *procFilter != "" {
		flt.Rules = append(flt.Rules, procmon.FilterRule{
			Field: "process", Relation: "contains", Value: *procFilter, Action: "include",
		})
	}
	if *pathFilter != "" {
		flt.Rules = append(flt.Rules, procmon.FilterRule{
			Field: "path", Relation: "contains", Value: *pathFilter, Action: "include",
		})
	}
	mon.SetFilter(flt)

	ctx, cancel := context.WithCancel(context.Background())
	if *dur > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), *dur)
	}
	defer cancel()

	mon.Start(ctx)
	defer mon.Pause()

	if !*asJSON {
		fmt.Println("OverTop Procmon Live Stream — Capturing Process, FileSystem, Registry & Network events (Ctrl+C to stop)")
		fmt.Printf("%-12s %-11s %-7s %-20s %-20s %-44s %s\n",
			"TIME", "CATEGORY", "PID", "PROCESS", "OPERATION", "PATH / ENDPOINT", "DETAIL")
		fmt.Println(strings.Repeat("─", 128))
	}

	var lastSeq uint64
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	ticker := time.NewTicker(350 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-sigCh:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			evs, _ := mon.Query(400)
			for _, ev := range evs {
				if ev.Seq <= lastSeq {
					continue
				}
				lastSeq = ev.Seq
				if *asJSON {
					writeJSON(ev)
				} else {
					pid := "—"
					if ev.PIDKnown {
						pid = fmt.Sprint(ev.PID)
					}
					fmt.Printf("%-12s %-11s %-7s %-20s %-20s %-44s %s [%s/%s]\n",
						ev.Timestamp.Format("15:04:05.000"), ev.Category, pid,
						truncate(ev.ProcessName, 20), truncate(ev.Operation, 20),
						truncate(ev.Path, 44), truncate(ev.Detail, 36), ev.Source, ev.Measurement)
				}
			}
		}
	}
}

func cmdForensics(ctx context.Context, prov hal.Provider, args []string) {
	fs := flag.NewFlagSet("forensics", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Emit JSON")
	showSecrets := fs.Bool("show-env-secrets", false, "Unmask secret environment variable values")
	_ = fs.Parse(reorderFlagsFirst(args))
	if fs.NArg() < 1 {
		fatalf("usage: otop forensics <pid> [--json]")
	}
	pid := mustParsePID(fs.Arg(0))

	pf, err := prov.InspectProcessForensics(ctx, pid)
	if err != nil {
		fatalf("forensics PID %d: %v", pid, err)
	}
	if !*showSecrets {
		for i := range pf.Environment {
			if pf.Environment[i].IsSecret {
				pf.Environment[i].Value = "[REDACTED]"
			}
		}
	}
	if *asJSON {
		writeJSON(pf)
		return
	}

	fmt.Printf("Process Forensics — PID %d (%s)\n", pf.PID, pf.Name)
	fmt.Printf("Image Path     : %s (%s / %s, %s)\n", pf.ExePath, pf.Architecture, pf.Subsystem, formatBytes(pf.FileSizeBytes))
	fmt.Printf("SHA-256        : %s\n", pf.SHA256)
	fmt.Printf("Signature      : %s (Signer: %s | Issuer: %s)\n", strings.ToUpper(pf.Signature.Status), pf.Signature.Subject, pf.Signature.Issuer)
	fmt.Printf("Command Line   : %s\n", pf.CommandLine)
	fmt.Printf("Working Dir    : %s\n", pf.CurrentDir)
	fmt.Printf("Token Security : User=%s | Integrity=%s | Elevated=%v | Session=%d\n",
		pf.Token.User, pf.Token.IntegrityLevel, pf.Token.IsElevated, pf.Token.SessionID)
	fmt.Printf("Mitigations    : %s | Private RWX Regions: %d\n", strings.Join(pf.Token.Mitigations, ", "), pf.RWXRegionCount)
	fmt.Printf("Environment    : %d variables captured\n", len(pf.Environment))
}

func cmdFindHandle(ctx context.Context, prov hal.Provider, args []string) {
	fs := flag.NewFlagSet("find-handle", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Emit JSON")
	_ = fs.Parse(reorderFlagsFirst(args))
	if fs.NArg() < 1 {
		fatalf("usage: otop find-handle <file-or-dll-substring> [--json]")
	}

	matches, err := prov.FindHandlesAndDLLs(ctx, fs.Arg(0))
	if err != nil {
		fatalf("find-handle: %v", err)
	}
	if *asJSON {
		writeJSON(matches)
		return
	}
	if len(matches) == 0 {
		fmt.Printf("No open handles or loaded modules matching %q\n", fs.Arg(0))
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PID\tPROCESS\tTYPE\tHANDLE/BASE\tTARGET")
	for _, m := range matches {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n",
			m.PID, truncate(m.ProcessName, 22), m.MatchKind, m.HandleOrRef, m.TargetPath)
	}
	_ = tw.Flush()
}

func cmdCloseHandle(prov hal.Provider, store *storage.Store, args []string) {
	if len(args) < 2 {
		fatalf("usage: otop close-handle <pid> <0xHANDLE>")
	}
	pid := mustParsePID(args[0])
	if err := prov.CloseRemoteHandle(pid, args[1]); err != nil {
		fatalf("close handle %s in PID %d: %v", args[1], pid, err)
	}
	_ = store.RecordEvent(context.Background(), storage.GovernorEvent{
		Category: "manual",
		PID:      pid,
		Action:   "close_handle",
		Details:  args[1],
	})
	fmt.Printf("Closed handle %s in PID %d\n", args[1], pid)
}

func cmdStrings(ctx context.Context, prov hal.Provider, args []string) {
	fs := flag.NewFlagSet("strings", flag.ExitOnError)
	minLen := fs.Int("min", 5, "Minimum string length")
	filter := fs.String("filter", "", "Substring filter (e.g. http, .dll, password)")
	limit := fs.Int("limit", 120, "Maximum matches")
	asJSON := fs.Bool("json", false, "Emit JSON")
	_ = fs.Parse(reorderFlagsFirst(args))
	if fs.NArg() < 1 {
		fatalf("usage: otop strings <pid> [--min 5] [--filter http] [--limit 120]")
	}
	pid := mustParsePID(fs.Arg(0))

	list, err := prov.ScanProcessStrings(ctx, pid, *minLen, *filter, *limit)
	if err != nil {
		fatalf("scan memory strings PID %d: %v", pid, err)
	}
	if *asJSON {
		writeJSON(list)
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ADDRESS\tENCODING\tSTRING")
	for _, s := range list {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", s.Address, s.Encoding, s.Value)
	}
	_ = tw.Flush()
}

func cmdHexDump(prov hal.Provider, args []string) {
	fs := flag.NewFlagSet("hexdump", flag.ExitOnError)
	size := fs.Int("bytes", 256, "Number of bytes to read")
	_ = fs.Parse(reorderFlagsFirst(args))
	if fs.NArg() < 2 {
		fatalf("usage: otop hexdump <pid> <0xADDRESS> [--bytes 256]")
	}
	pid := mustParsePID(fs.Arg(0))
	dump, err := prov.ReadProcessMemoryHex(pid, fs.Arg(1), *size)
	if err != nil {
		fatalf("hexdump PID %d @ %s: %v", pid, fs.Arg(1), err)
	}
	for _, ln := range dump.Lines {
		fmt.Println(ln)
	}
}

func cmdVerifySig(ctx context.Context, prov hal.Provider, args []string) {
	if len(args) < 1 {
		fatalf("usage: otop verify <file-path | pid>")
	}
	target := args[0]
	if pid64, err := strconv.ParseUint(target, 10, 32); err == nil {
		ins, err := prov.InspectProcess(ctx, uint32(pid64))
		if err != nil || ins.ExePath == "" {
			fatalf("resolve PID %d path: %v", pid64, err)
		}
		target = ins.ExePath
	}
	sig := prov.VerifyFileSignature(target)
	fmt.Printf("File      : %s\nStatus    : %s\nPublisher : %s\nIssuer    : %s\n",
		target, strings.ToUpper(sig.Status), sig.Subject, sig.Issuer)
}

func cmdRiskScan(ctx context.Context, prov hal.Provider, args []string) {
	fs := flag.NewFlagSet("risk-scan", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Emit JSON")
	_ = fs.Parse(args)

	sCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	findings, err := toolkit.ScanSecurityRisks(sCtx, prov)
	if err != nil {
		fatalf("risk-scan: %v", err)
	}
	if *asJSON {
		writeJSON(findings)
		return
	}
	if len(findings) == 0 {
		fmt.Println("Security Risk Scan Clean: 0 masquerading, temp-execution, or suspicious RWX anomalies detected.")
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tCATEGORY\tPID\tPROCESS\tSIGNATURE\tDETAILS")
	for _, f := range findings {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n",
			strings.ToUpper(f.Severity), f.Category, f.PID, f.ProcessName, f.SignatureStatus, f.Description)
	}
	_ = tw.Flush()
}

func cmdCleanRAM(ctx context.Context, prov hal.Provider, store *storage.Store) {
	rep, err := toolkit.CleanSystemRAM(ctx, prov)
	if err != nil {
		fatalf("clean-ram: %v", err)
	}
	_ = store.RecordEvent(ctx, storage.GovernorEvent{
		Category:    "toolkit",
		ProcessName: "System",
		Action:      "ram_clean",
		Details:     fmt.Sprintf("Trimmed %d processes, reclaimed %s", rep.TrimmedProcesses, formatBytes(rep.ReclaimedBytes)),
	})
	fmt.Printf("RAM Cleaner Complete: Trimmed %d background processes | Before: %s -> After: %s (Reclaimed: %s)\n",
		rep.TrimmedProcesses, formatBytes(rep.BeforeUsedBytes), formatBytes(rep.AfterUsedBytes), formatBytes(rep.ReclaimedBytes))
}

func cmdUsers(ctx context.Context, prov hal.Provider, args []string) {
	fs := flag.NewFlagSet("users", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Emit JSON")
	_ = fs.Parse(args)

	sessions, err := prov.ListUserSessions(ctx)
	if err != nil {
		fatalf("users: %v", err)
	}
	if *asJSON {
		writeJSON(sessions)
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SESSION\tUSER\tDOMAIN\tSTATE\tPROCESSES\tCPU %\tMEMORY")
	for _, u := range sessions {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%d\t%.1f%%\t%s\n",
			u.SessionID, u.Username, u.Domain, u.State, u.ProcessCount, u.CPUPercent, formatBytes(u.MemoryBytes))
	}
	_ = tw.Flush()
}

func cmdTasks(ctx context.Context, prov hal.Provider, args []string) {
	fs := flag.NewFlagSet("tasks", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Emit JSON")
	_ = fs.Parse(args)

	tasks, err := prov.ListScheduledTasks(ctx)
	if err != nil {
		fatalf("scheduled tasks: %v", err)
	}
	if *asJSON {
		writeJSON(tasks)
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ENABLED\tTRIGGER\tNAME\tCOMMAND")
	for _, t := range tasks {
		fmt.Fprintf(tw, "%v\t%s\t%s\t%s\n",
			t.Enabled, t.Trigger, truncate(t.Name, 30), truncate(t.Command, 56))
	}
	_ = tw.Flush()
}
