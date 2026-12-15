package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/huntandharden/OverTop/internal/detect"
	"github.com/huntandharden/OverTop/internal/export"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/storage"
)

// cmdExport implements `otop export <detections|audit> --to <file|http(s)://|syslog+udp://|syslog+tcp://>`.
func cmdExport(ctx context.Context, env *portable.Environment, prov hal.Provider, store *storage.Store, args []string) {
	if len(args) < 3 || args[1] != "--to" || (args[0] != "detections" && args[0] != "audit") {
		fatalf("usage: otop export <detections|audit> --to <file | http(s)://host/path | syslog+udp://host:514 | syslog+tcp://host:514> [--format ecs|ocsf]")
	}
	ocsf := false
	if len(args) >= 5 && args[3] == "--format" {
		switch args[4] {
		case "ocsf":
			ocsf = true
		case "ecs":
		default:
			fatalf("unknown format %q (ecs or ocsf)", args[4])
		}
	}
	host, _ := os.Hostname()
	var docs []export.Doc
	if args[0] == "detections" {
		procs, err := prov.ListProcesses(ctx)
		if err != nil {
			fatalf("list processes: %v", err)
		}
		now := time.Now()
		rules, _, _ := detect.AllRules(env.DataDir)
		for _, f := range detect.Evaluate(procs, rules) {
			if ocsf {
				docs = append(docs, export.OCSFFromFinding(f, host, now))
			} else {
				docs = append(docs, export.FromFinding(f, host, now))
			}
		}
	} else {
		evs, err := store.ListEvents(ctx, 1000)
		if err != nil {
			fatalf("read audit log: %v", err)
		}
		for _, e := range evs {
			if ocsf {
				docs = append(docs, export.OCSFFromGovernorEvent(e, host))
			} else {
				docs = append(docs, export.FromGovernorEvent(e, host))
			}
		}
	}
	if err := export.Send(ctx, args[2], docs); err != nil {
		fatalf("export: %v", err)
	}
	fmt.Printf("Exported %d document(s) to %s\n", len(docs), args[2])
}
