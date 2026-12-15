package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/huntandharden/OverTop/internal/ai"
	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/mcp"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/storage"
)

func cmdAI(ctx context.Context, cfg portable.Config, sampler *core.Sampler, store *storage.Store, args []string) {
	if len(args) < 1 {
		fatalf("usage: otop ai <explain <pid|name> | advise>")
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	aiCli := ai.NewClient(cfg.AI, cfg.General.Language)
	aiCtx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	switch sub {
	case "explain":
		if len(rest) < 1 {
			fatalf("usage: otop ai explain <pid|name>")
		}
		ws, err := sampler.CollectPrimed(ctx, 180*time.Millisecond)
		if err != nil {
			fatalf("sample processes: %v", err)
		}
		target := rest[0]
		var matched *hal.ProcessSnapshot
		if pid64, err := strconv.ParseUint(target, 10, 32); err == nil {
			for i := range ws.Processes {
				if ws.Processes[i].PID == uint32(pid64) {
					matched = &ws.Processes[i]
					break
				}
			}
		} else {
			q := strings.ToLower(target)
			for i := range ws.Processes {
				if strings.ToLower(ws.Processes[i].Name) == q || strings.Contains(strings.ToLower(ws.Processes[i].Name), q) {
					matched = &ws.Processes[i]
					break
				}
			}
		}
		if matched == nil {
			fatalf("process %q not found", target)
		}
		ins, _ := sampler.Provider().InspectProcess(ctx, matched.PID)
		ans, err := aiCli.ExplainProcess(aiCtx, *matched, ins)
		if err != nil {
			fatalf("ai explain: %v", err)
		}
		fmt.Println(ans)

	case "advise":
		ws, err := sampler.CollectPrimed(ctx, 200*time.Millisecond)
		if err != nil {
			fatalf("sample system: %v", err)
		}
		var culprits []storage.SpikeCulprit
		var events []storage.GovernorEvent
		if store != nil {
			if peak, err := store.Peak(ctx, time.Now().Add(-15*time.Minute)); err == nil && peak != nil {
				culprits, _ = store.AttributeSpike(ctx, peak.Timestamp, 4*time.Second)
			}
			events, _ = store.ListEvents(ctx, 15)
		}
		ans, err := aiCli.AdviseSystem(aiCtx, ws, culprits, events)
		if err != nil {
			fatalf("ai advise: %v", err)
		}
		fmt.Println(ans)

	default:
		fatalf("unknown ai subcommand %q (expected: explain, advise)", sub)
	}
}

func cmdMCP(env *portable.Environment, sampler *core.Sampler, store *storage.Store, args []string) {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	allowControl := fs.Bool("allow-control", false, "Opt-in to expose process control tools (eco, cpu_cap, trim, kill)")
	allowTool := fs.String("allow-tool", "", "Comma-separated allow-list of control tools (default: all control tools)")
	apply := fs.Bool("apply", false, "Actually execute control tools. Without it they only record a dry-run plan")
	_ = fs.Parse(args)
	if os.Getenv("OVERTOP_READONLY") == "1" && *allowControl {
		fatalf("--allow-control is disabled in read-only forensic mode (OVERTOP_READONLY=1)")
	}

	srv := mcp.NewServer(env, sampler, store, *allowControl)
	if *allowTool != "" {
		srv.Restrict(strings.Split(*allowTool, ","), *apply)
	} else {
		srv.Restrict(nil, *apply)
	}
	if err := srv.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fatalf("mcp server error: %v", err)
	}
}
