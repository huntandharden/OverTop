package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/huntandharden/OverTop/internal/docker"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/storage"
)

func cmdAffinity(prov hal.Provider, store *storage.Store, args []string) {
	if len(args) < 2 {
		fatalf("usage: otop affinity <pid> <0xHEXMASK | core0,core1,...>")
	}
	pid := mustParsePID(args[0])
	mask, err := parseCoreMaskSpec(args[1])
	if err != nil || mask == 0 {
		fatalf("invalid core mask %q: %v", args[1], err)
	}
	if err := prov.SetAffinity(pid, mask); err != nil {
		fatalf("set affinity on PID %d: %v", pid, err)
	}
	_ = store.RecordEvent(context.Background(), storage.GovernorEvent{
		Category: "manual",
		PID:      pid,
		Action:   "affinity",
		Details:  fmt.Sprintf("mask=0x%x", mask),
	})
	fmt.Printf("Core affinity mask set to 0x%x for PID %d\n", mask, pid)
}

func parseCoreMaskSpec(spec string) (uint64, error) {
	s := strings.TrimSpace(strings.ToLower(spec))
	if strings.HasPrefix(s, "0x") {
		return strconv.ParseUint(s[2:], 16, 64)
	}
	if strings.Contains(s, ",") || strings.Contains(s, "-") {
		var mask uint64
		for _, part := range strings.Split(s, ",") {
			part = strings.TrimSpace(part)
			if strings.Contains(part, "-") {
				bounds := strings.SplitN(part, "-", 2)
				lo, err1 := strconv.Atoi(bounds[0])
				hi, err2 := strconv.Atoi(bounds[1])
				if err1 != nil || err2 != nil || lo < 0 || hi >= 64 || lo > hi {
					return 0, fmt.Errorf("invalid range %q", part)
				}
				for c := lo; c <= hi; c++ {
					mask |= (uint64(1) << uint(c))
				}
			} else {
				idx, err := strconv.Atoi(part)
				if err != nil || idx < 0 || idx >= 64 {
					return 0, fmt.Errorf("invalid core index %q", part)
				}
				mask |= (uint64(1) << uint(idx))
			}
		}
		return mask, nil
	}
	return strconv.ParseUint(s, 10, 64)
}

func cmdStartup(ctx context.Context, prov hal.Provider, store *storage.Store, args []string) {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(args[0])
		rest = args[1:]
	}

	switch sub {
	case "list":
		fs := flag.NewFlagSet("startup list", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Emit JSON")
		_ = fs.Parse(rest)

		items, err := prov.ListStartupItems(ctx)
		if err != nil {
			fatalf("list startup items: %v", err)
		}
		if *asJSON {
			writeJSON(items)
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "STATE\tSCOPE\tNAME\tID\tCOMMAND")
		for _, it := range items {
			st := "ENABLED"
			if !it.Enabled {
				st = "DISABLED"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
				st, it.Scope, truncate(it.Name, 24), truncate(it.ID, 34), truncate(it.Command, 48))
		}
		_ = tw.Flush()

	case "enable", "disable":
		if len(rest) < 1 {
			fatalf("usage: otop startup %s <id>", sub)
		}
		enable := sub == "enable"
		id := rest[0]
		if err := prov.SetStartupItemEnabled(id, enable); err != nil {
			fatalf("%s startup item %q: %v", sub, id, err)
		}
		_ = store.RecordEvent(ctx, storage.GovernorEvent{
			Category:    "manual",
			ProcessName: id,
			Action:      "startup_" + sub,
			Details:     fmt.Sprintf("enabled=%v", enable),
		})
		fmt.Printf("Startup item %q set to enabled=%v\n", id, enable)

	default:
		fatalf("unknown startup subcommand %q (expected: list, enable, disable)", sub)
	}
}

func cmdServices(ctx context.Context, prov hal.Provider, store *storage.Store, args []string) {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(args[0])
		rest = args[1:]
	}

	switch sub {
	case "list":
		fs := flag.NewFlagSet("services list", flag.ExitOnError)
		stateFilter := fs.String("state", "all", "Filter state: running, stopped, all")
		query := fs.String("filter", "", "Substring filter")
		limit := fs.Int("limit", 50, "Max services to show")
		asJSON := fs.Bool("json", false, "Emit JSON")
		_ = fs.Parse(rest)

		svcs, err := prov.ListServices(ctx)
		if err != nil {
			fatalf("list services: %v", err)
		}
		q := strings.ToLower(strings.TrimSpace(*query))
		stF := strings.ToLower(strings.TrimSpace(*stateFilter))
		filtered := make([]hal.ServiceItem, 0, len(svcs))
		for _, sv := range svcs {
			if stF != "" && stF != "all" && strings.ToLower(sv.State) != stF {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(sv.Name), q) && !strings.Contains(strings.ToLower(sv.DisplayName), q) {
				continue
			}
			filtered = append(filtered, sv)
		}
		if *limit > 0 && len(filtered) > *limit {
			filtered = filtered[:*limit]
		}
		if *asJSON {
			writeJSON(filtered)
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "STATE\tSTART\tPID\tNAME\tDISPLAY NAME")
		for _, sv := range filtered {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n",
				sv.State, sv.StartType, sv.PID, truncate(sv.Name, 28), truncate(sv.DisplayName, 44))
		}
		_ = tw.Flush()

	case "start", "stop", "restart":
		if len(rest) < 1 {
			fatalf("usage: otop services %s <service-name>", sub)
		}
		name := rest[0]
		if err := prov.ControlService(name, sub); err != nil {
			fatalf("%s service %q: %v", sub, name, err)
		}
		_ = store.RecordEvent(ctx, storage.GovernorEvent{
			Category:    "manual",
			ProcessName: name,
			Action:      "service_" + sub,
		})
		fmt.Printf("Service %q action %q completed\n", name, sub)

	default:
		fatalf("unknown services subcommand %q (expected: list, start, stop, restart)", sub)
	}
}

func cmdApps(ctx context.Context, prov hal.Provider, args []string) {
	fs := flag.NewFlagSet("apps", flag.ExitOnError)
	query := fs.String("filter", "", "Substring filter")
	limit := fs.Int("limit", 40, "Max rows")
	asJSON := fs.Bool("json", false, "Emit JSON")
	_ = fs.Parse(args)

	apps, err := prov.ListInstalledApps(ctx)
	if err != nil {
		fatalf("list installed apps: %v", err)
	}
	q := strings.ToLower(strings.TrimSpace(*query))
	if q != "" {
		filtered := make([]hal.InstalledApp, 0, len(apps))
		for _, a := range apps {
			if strings.Contains(strings.ToLower(a.Name), q) || strings.Contains(strings.ToLower(a.Publisher), q) {
				filtered = append(filtered, a)
			}
		}
		apps = filtered
	}
	if *limit > 0 && len(apps) > *limit {
		apps = apps[:*limit]
	}
	if *asJSON {
		writeJSON(apps)
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "APPLICATION\tVERSION\tPUBLISHER\tSIZE")
	for _, a := range apps {
		sz := "-"
		if a.SizeBytes > 0 {
			sz = formatBytes(a.SizeBytes)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
			truncate(a.Name, 36), truncate(a.Version, 16), truncate(a.Publisher, 28), sz)
	}
	_ = tw.Flush()
}

func cmdDocker(ctx context.Context, args []string) {
	sub := "ps"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(args[0])
		rest = args[1:]
	}

	cli := docker.NewAuto()

	switch sub {
	case "ps", "list":
		fs := flag.NewFlagSet("docker ps", flag.ExitOnError)
		all := fs.Bool("all", true, "Include stopped containers")
		query := fs.String("filter", "", "Filter by container, image, or Compose project")
		asJSON := fs.Bool("json", false, "Emit JSON")
		_ = fs.Parse(rest)

		containers, err := cli.ListContainers(ctx, *all, *query)
		if err != nil {
			fatalf("docker engine unavailable (%s): %v", cli.Endpoint(), err)
		}
		if *asJSON {
			writeJSON(containers)
			return
		}
		if len(containers) == 0 {
			fmt.Printf("Connected to Docker (%s): 0 containers matching filter.\n", cli.Endpoint())
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tCOMPOSE\tSTATE\tHEALTH\tCPU %\tMEMORY\tIMAGE")
		for _, ct := range containers {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%.1f%%\t%s\t%s\n",
				ct.ID, truncate(ct.Name, 24), truncate(ct.ComposeProject, 16),
				ct.State, ct.Health, ct.CPUPercent, formatBytes(ct.MemUsedBytes), truncate(ct.Image, 26))
		}
		_ = tw.Flush()

	case "compose":
		fs := flag.NewFlagSet("docker compose", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Emit JSON")
		_ = fs.Parse(rest)

		containers, err := cli.ListContainers(ctx, true, "")
		if err != nil {
			fatalf("docker engine unavailable (%s): %v", cli.Endpoint(), err)
		}
		groups := docker.GroupByCompose(containers)
		if *asJSON {
			writeJSON(groups)
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "COMPOSE PROJECT\tRUNNING\tTOTAL\tCPU %\tTOTAL MEMORY")
		for _, g := range groups {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%.1f%%\t%s\n",
				g.Project, g.RunningCount, g.TotalCount, g.TotalCPU, formatBytes(g.TotalMemBytes))
		}
		_ = tw.Flush()

	case "logs":
		fs := flag.NewFlagSet("docker logs", flag.ExitOnError)
		tail := fs.Int("tail", 200, "Number of trailing log lines (max 1000)")
		_ = fs.Parse(reorderFlagsFirst(rest))
		if fs.NArg() < 1 {
			fatalf("usage: otop docker logs <container-id-or-name> [--tail 200]")
		}
		lines, err := cli.TailLogs(ctx, fs.Arg(0), *tail)
		if err != nil {
			fatalf("fetch container logs: %v", err)
		}
		for _, ln := range lines {
			fmt.Println(ln)
		}

	default:
		fatalf("unknown docker subcommand %q (expected: ps, compose, logs)", sub)
	}
}
