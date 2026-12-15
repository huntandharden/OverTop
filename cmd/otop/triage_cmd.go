package main

import (
	"context"
	"fmt"

	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/triage"
)

// cmdTriage implements `otop triage collect <dir>` and `otop triage verify <dir>`.
func cmdTriage(ctx context.Context, env *portable.Environment, prov hal.Provider, args []string) {
	if len(args) < 2 || (args[0] != "collect" && args[0] != "verify") {
		fatalf("usage: otop triage collect <dir> | otop triage verify <dir>")
	}
	if args[0] == "collect" {
		m, err := triage.Collect(ctx, prov, args[1], env.IsElevated)
		if err != nil {
			fatalf("triage: %v", err)
		}
		h, _ := triage.ManifestHash(args[1])
		fmt.Printf("Triage bundle written to %s (%d files, host %s, collector %s)\n", args[1], len(m.Files), m.Host, m.Collector)
		for _, l := range m.Limitations {
			fmt.Printf("  limitation: %s\n", l)
		}
		fmt.Printf("manifest.json SHA-256: %s\nRecord this hash outside the bundle (ticket / custody form).\n", h)
		return
	}
	problems, err := triage.Verify(args[1])
	if err != nil {
		fatalf("verify: %v", err)
	}
	if len(problems) == 0 {
		fmt.Println("OK: every file matches the manifest.")
		return
	}
	for _, p := range problems {
		fmt.Println("MISMATCH:", p)
	}
	fatalf("%d problem(s) found", len(problems))
}
