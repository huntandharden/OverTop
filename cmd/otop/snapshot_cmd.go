package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/snapshot"
)

// cmdSnapshot implements `otop snapshot save <file>` and `otop snapshot diff <file> [--json]`.
func cmdSnapshot(ctx context.Context, prov hal.Provider, args []string) {
	if len(args) < 2 || (args[0] != "save" && args[0] != "diff") {
		fatalf("usage: otop snapshot save <file> | otop snapshot diff <file> [--json]")
	}
	cur := snapshot.Capture(ctx, prov)
	for sec, msg := range cur.Errors {
		fmt.Fprintf(os.Stderr, "note: section %s unavailable on this platform: %s\n", sec, msg)
	}
	if args[0] == "save" {
		raw, err := json.MarshalIndent(cur, "", "  ")
		if err != nil {
			fatalf("encode snapshot: %v", err)
		}
		if err := os.WriteFile(args[1], raw, 0o600); err != nil {
			fatalf("write %s: %v", args[1], err)
		}
		fmt.Printf("Snapshot saved to %s\n", args[1])
		return
	}
	raw, err := os.ReadFile(args[1])
	if err != nil {
		fatalf("read baseline: %v", err)
	}
	var base snapshot.Snapshot
	if err := json.Unmarshal(raw, &base); err != nil {
		fatalf("parse baseline: %v", err)
	}
	changes := snapshot.Diff(&base, cur)
	if len(args) > 2 && args[2] == "--json" {
		out, _ := json.MarshalIndent(changes, "", "  ")
		fmt.Println(string(out))
		return
	}
	if len(changes) == 0 {
		fmt.Printf("No changes since %s\n", base.TakenAt.Format("2006-01-02 15:04:05 MST"))
		return
	}
	for _, c := range changes {
		switch c.Kind {
		case "added":
			fmt.Printf("+ [%s] %s  %s\n", c.Section, c.Key, c.After)
		case "removed":
			fmt.Printf("- [%s] %s  %s\n", c.Section, c.Key, c.Before)
		default:
			fmt.Printf("~ [%s] %s  %s -> %s\n", c.Section, c.Key, c.Before, c.After)
		}
	}
}
