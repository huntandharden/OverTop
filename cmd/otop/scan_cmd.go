package main

import (
	"fmt"
	"os"

	"github.com/huntandharden/OverTop/internal/scan"
)

// cmdScan implements `otop scan <rules.json> <file>...` (pattern IOC sweep).
func cmdScan(args []string) {
	if len(args) < 2 {
		fatalf("usage: otop scan <rules.json|rules.yar> <file>...")
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		fatalf("read rules: %v", err)
	}
	scanFile, err := scan.ParseAny(raw) // JSON rules or YARA (.yar) source
	if err != nil {
		fatalf("%v", err)
	}
	hit := false
	for _, f := range args[1:] {
		ms, err := scanFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
			continue
		}
		for _, m := range ms {
			hit = true
			fmt.Printf("%s: MATCH %s (%d pattern(s))\n", f, m.Rule, m.Hits)
		}
	}
	if !hit {
		fmt.Println("No rule matched.")
	}
}
