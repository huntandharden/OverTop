package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/huntandharden/OverTop/internal/detect"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/portable"
)

// cmdDetect runs the built-in behavioral rules over the current process list.
func cmdDetect(ctx context.Context, env *portable.Environment, prov hal.Provider, args []string) {
	procs, err := prov.ListProcesses(ctx)
	if err != nil {
		fatalf("list processes: %v", err)
	}
	rules, ruleErrs, custom := detect.AllRules(env.DataDir)
	for _, e := range ruleErrs {
		fmt.Fprintf(os.Stderr, "sigma rule skipped: %s\n", e)
	}
	if custom > 0 {
		fmt.Fprintf(os.Stderr, "%d Sigma rule(s) loaded from %s\n", custom, detect.RulesDir(env.DataDir))
	}
	findings := detect.Evaluate(procs, rules)
	if len(args) > 0 && args[0] == "--json" {
		out, _ := json.MarshalIndent(findings, "", "  ")
		fmt.Println(string(out))
		return
	}
	if len(findings) == 0 {
		fmt.Printf("No rule matched among %d processes (heuristic coverage only; short-lived processes between samples are not seen).\n", len(procs))
		return
	}
	for _, f := range findings {
		fmt.Printf("[%s] %s (%s) pid=%d %s\n    %s\n", f.Confidence, f.Title, f.Technique, f.PID, f.Process, f.Rationale)
	}
}
